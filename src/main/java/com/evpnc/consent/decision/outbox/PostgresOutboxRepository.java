package com.evpnc.consent.decision.outbox;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** PostgreSQL transactional outbox repository using a dedicated Hikari pool and advisory-locked DDL. */
public class PostgresOutboxRepository implements OutboxRepository, AutoCloseable {

    /** Supplies JDBC connections for PostgreSQL outbox operations. */
    @FunctionalInterface public interface ConnectionSupplier { Connection get() throws SQLException; }
    @FunctionalInterface
    private interface SqlBinder { void bind(PreparedStatement ps, Connection c) throws SQLException; }

    private static final Logger log = LoggerFactory.getLogger(PostgresOutboxRepository.class);
    private static final String COLS = "outbox_id, sequence_no, producer_service, tenant_id, driver_ref, "
            + "aggregate_type, aggregate_id, aggregate_version, event_id, event_type, topic, partition_key, "
            + "payload_json::text AS payload_json, headers_json::text AS headers_json, correlation_id, traceparent, "
            + "status, worker_id, claim_token, claimed_at, lease_expires_at, attempts, max_attempts, "
            + "next_attempt_at, published_at, kafka_partition, kafka_offset, last_error, created_at, updated_at";
    private static final String DDL_TABLE = "CREATE TABLE IF NOT EXISTS public.consent_outbox_events ("
            + "outbox_id UUID PRIMARY KEY, sequence_no BIGSERIAL NOT NULL, producer_service VARCHAR(64) NOT NULL "
            + "CHECK (producer_service IN ('consent-registry', 'consent-decision')), tenant_id VARCHAR(64) NOT NULL, "
            + "driver_ref VARCHAR(128), aggregate_type VARCHAR(64) NOT NULL CHECK (aggregate_type IN "
            + "('CONSENT_GRANT', 'CONSENT_DECISION', 'PROPAGATION_TASK')), aggregate_id UUID NOT NULL, "
            + "aggregate_version BIGINT NOT NULL DEFAULT 1 CHECK (aggregate_version >= 1), event_id UUID NOT NULL, "
            + "event_type VARCHAR(64) NOT NULL, topic VARCHAR(128) NOT NULL, partition_key VARCHAR(256) NOT NULL, "
            + "payload_json JSONB NOT NULL, headers_json JSONB NOT NULL DEFAULT '{}'::jsonb, correlation_id "
            + "VARCHAR(128), traceparent VARCHAR(128), status VARCHAR(24) NOT NULL DEFAULT 'PENDING' CHECK "
            + "(status IN ('PENDING', 'IN_FLIGHT', 'PUBLISHED', 'FAILED', 'DEAD_LETTER')), worker_id VARCHAR(128), "
            + "claim_token UUID, claimed_at TIMESTAMPTZ, lease_expires_at TIMESTAMPTZ, attempts INTEGER NOT NULL "
            + "DEFAULT 0 CHECK (attempts >= 0), max_attempts INTEGER NOT NULL DEFAULT 0 CHECK (max_attempts >= 0), "
            + "next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), published_at TIMESTAMPTZ, kafka_partition "
            + "INTEGER, kafka_offset BIGINT, last_error VARCHAR(512), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
            + "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), CONSTRAINT uq_consent_outbox_sequence_no UNIQUE "
            + "(sequence_no), CONSTRAINT uq_consent_outbox_event_id UNIQUE (event_id))";
    private static final String[] DDL = { "SELECT pg_advisory_xact_lock(748291043)", DDL_TABLE,
        "ALTER TABLE public.consent_outbox_events ADD COLUMN IF NOT EXISTS driver_ref VARCHAR(128), "
                + "ADD COLUMN IF NOT EXISTS worker_id VARCHAR(128)",
        "CREATE INDEX IF NOT EXISTS idx_outbox_relay_poll ON public.consent_outbox_events (sequence_no ASC) INCLUDE "
                + "(producer_service, topic, partition_key, status, next_attempt_at, lease_expires_at) "
                + "WHERE status IN ('PENDING', 'IN_FLIGHT', 'FAILED')",
        "CREATE INDEX IF NOT EXISTS idx_outbox_hol_partition ON public.consent_outbox_events (topic, partition_key, "
                + "sequence_no ASC) WHERE status IN ('PENDING', 'IN_FLIGHT', 'FAILED')",
        "CREATE INDEX IF NOT EXISTS idx_outbox_tenant_seq ON public.consent_outbox_events (tenant_id, sequence_no "
                + "DESC)",
        "CREATE INDEX IF NOT EXISTS idx_outbox_tenant_producer_driver ON public.consent_outbox_events "
                + "(tenant_id, producer_service, driver_ref, sequence_no ASC)",
        "CREATE TABLE IF NOT EXISTS public.processed_outbox_events (consumer_group VARCHAR(128) NOT NULL, "
                + "event_id UUID NOT NULL, topic VARCHAR(128) NOT NULL, kafka_partition INTEGER NOT NULL, "
                + "kafka_offset BIGINT NOT NULL, processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
                + "PRIMARY KEY (consumer_group, event_id))" };

    private final HikariDataSource managedDataSource;
    private final ConnectionSupplier connectionSupplier;

    public PostgresOutboxRepository(String url, String user, String pass) {
        if (url == null || url.isBlank()) { throw new IllegalStateException("DATABASE_URL required"); }
        HikariConfig cfg = new HikariConfig(); cfg.setJdbcUrl(url.trim());
        cfg.setUsername(user == null ? "" : user.trim()); cfg.setPassword(pass == null ? "" : pass);
        cfg.setMaximumPoolSize(6); cfg.setMinimumIdle(1); cfg.setConnectionTimeout(5000L);
        cfg.setPoolName("con-decision-outbox-hikari");
        this.managedDataSource = new HikariDataSource(cfg);
        this.connectionSupplier = this.managedDataSource::getConnection;
    }
    PostgresOutboxRepository(ConnectionSupplier supplier) {
        this.managedDataSource = null; this.connectionSupplier = Objects.requireNonNull(supplier);
    }
    public void initializeSchema() {
        try (Connection conn = connectionSupplier.get()) {
            boolean orig = conn.getAutoCommit(); conn.setAutoCommit(false);
            try (Statement st = conn.createStatement()) {
                for (String stmt : DDL) { st.execute(stmt); } conn.commit();
            } catch (SQLException ex) {
                try { conn.rollback(); } catch (SQLException r) { log.warn("Rollback DDL failed", r); } throw ex;
            } finally {
                try { conn.setAutoCommit(orig); } catch (SQLException a) { log.warn("Restore autoCommit", a); }
            }
        } catch (SQLException ex) { throw new IllegalStateException("Failed initializing PostgreSQL outbox", ex); }
    }

    @Override public OutboxEvent insertIdempotent(OutboxEvent ev) {
        Objects.requireNonNull(ev, "event must not be null");
        UUID oid = ev.outboxId() != null ? ev.outboxId() : UUID.randomUUID();
        Instant now = ev.createdAt() != null ? ev.createdAt() : Instant.now();
        Instant nextAt = ev.nextAttemptAt() != null ? ev.nextAttemptAt() : now;
        String ins = "INSERT INTO public.consent_outbox_events (outbox_id, producer_service, tenant_id, driver_ref, "
                + "aggregate_type, aggregate_id, aggregate_version, event_id, event_type, topic, partition_key, "
                + "payload_json, headers_json, correlation_id, traceparent, status, attempts, max_attempts, "
                + "next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                + "CAST(? AS jsonb), CAST(? AS jsonb), ?, ?, 'PENDING', 0, ?, ?, ?, ?) "
                + "ON CONFLICT (event_id) DO NOTHING RETURNING " + COLS;
        List<OutboxEvent> insRows = queryList(ins, (ps, c) -> bindAll(c, ps, 1, oid, ev.producerService(),
                ev.tenantId().trim().toLowerCase(Locale.ROOT), ev.driverRef(), ev.aggregateType(), ev.aggregateId(),
                Math.max(1L, ev.aggregateVersion()), ev.eventId(), ev.eventType(), ev.topic(), ev.partitionKey(),
                ev.payloadJson(), ev.headersJson() != null ? ev.headersJson() : "{}", ev.correlationId(),
                ev.traceparent(), Math.max(0, ev.maxAttempts()), Timestamp.from(nextAt), Timestamp.from(now),
                Timestamp.from(now)), "Failed inserting outbox event");
        if (!insRows.isEmpty()) { return insRows.getFirst(); }
        List<OutboxEvent> exRows = queryList("SELECT " + COLS + " FROM public.consent_outbox_events WHERE event_id = ?",
                (ps, c) -> ps.setObject(1, ev.eventId()), "Failed loading existing outbox event");
        if (!exRows.isEmpty()) { return exRows.getFirst(); }
        throw new IllegalStateException("Outbox event missing after idempotent insert: " + ev.eventId());
    }

    @Override public List<OutboxEvent> claimBatch(List<String> producers, int batchSize, Duration leaseDuration,
            String workerId, UUID claimToken, Instant now, boolean ignoreBackoff) {
        if (batchSize <= 0 || producers == null || producers.isEmpty()) { return List.of(); }
        String pend = ignoreBackoff ? "e.status IN ('PENDING', 'FAILED')"
                : "(e.status IN ('PENDING', 'FAILED') AND e.next_attempt_at <= ?)";
        String sql = "WITH candidates AS (SELECT e.outbox_id FROM public.consent_outbox_events e WHERE (" + pend
                + " OR (e.status = 'IN_FLIGHT' AND (e.lease_expires_at IS NULL OR e.lease_expires_at <= ?))) "
                + "AND e.producer_service = ANY(?) AND NOT EXISTS (SELECT 1 FROM public.consent_outbox_events prev "
                + "WHERE prev.topic = e.topic AND prev.partition_key = e.partition_key AND prev.status IN ('PENDING', "
                + "'IN_FLIGHT', 'FAILED') AND prev.sequence_no < e.sequence_no) ORDER BY e.sequence_no ASC LIMIT ? "
                + "FOR UPDATE OF e SKIP LOCKED) UPDATE public.consent_outbox_events target SET status = 'IN_FLIGHT', "
                + "worker_id = ?, claim_token = ?, claimed_at = ?, lease_expires_at = ?, "
                + "attempts = target.attempts + 1, updated_at = ? FROM candidates "
                + "WHERE target.outbox_id = candidates.outbox_id RETURNING target." + COLS;
        Timestamp nowTs = Timestamp.from(now);
        List<OutboxEvent> claimed = new ArrayList<>(queryList(sql, (ps, conn) -> {
            int i = 1;
            if (!ignoreBackoff) { ps.setTimestamp(i++, nowTs); }
            bindAll(conn, ps, i, nowTs, producers.toArray(String[]::new), batchSize, workerId, claimToken,
                    nowTs, Timestamp.from(now.plus(leaseDuration)), nowTs);
        }, "Failed claiming outbox batch"));
        claimed.sort(Comparator.comparingLong(OutboxEvent::sequenceNo));
        return List.copyOf(claimed);
    }

    @Override public boolean markPublished(UUID id, UUID token, Instant pubAt, int part, long offset) {
        Timestamp ts = Timestamp.from(pubAt);
        return upd("UPDATE public.consent_outbox_events SET status = 'PUBLISHED', published_at = ?, "
                + "kafka_partition = ?, kafka_offset = ?, claim_token = NULL, lease_expires_at = NULL, "
                + "last_error = NULL, updated_at = ? WHERE outbox_id = ? AND claim_token = ? AND status = 'IN_FLIGHT'",
                "Failed marking PUBLISHED", ts, part, offset, ts, id, token) > 0;
    }

    @Override public boolean markFailed(UUID id, UUID token, String lastError, Instant nextAt, Instant now) {
        Timestamp nowTs = Timestamp.from(now);
        return upd("UPDATE public.consent_outbox_events SET status = CASE WHEN max_attempts > 0 AND attempts >= "
                + "max_attempts THEN 'DEAD_LETTER' ELSE 'FAILED' END, next_attempt_at = CASE WHEN max_attempts > 0 "
                + "AND attempts >= max_attempts THEN ? ELSE ? END, claim_token = NULL, lease_expires_at = NULL, "
                + "last_error = ?, updated_at = ? WHERE outbox_id = ? AND claim_token = ? AND status = 'IN_FLIGHT'",
                "Failed marking FAILED", nowTs, Timestamp.from(nextAt), lastError, nowTs, id, token) > 0;
    }

    @Override public boolean releaseUnattemptedToPending(UUID id, UUID token, Instant nextAt, Instant now) {
        return upd("UPDATE public.consent_outbox_events SET status = 'PENDING', attempts = GREATEST(0, attempts - 1), "
                + "claim_token = NULL, lease_expires_at = NULL, next_attempt_at = ?, updated_at = ? WHERE outbox_id = ?"
                + " AND claim_token = ? AND status = 'IN_FLIGHT'", "Failed releasing outbox event",
                Timestamp.from(nextAt), Timestamp.from(now), id, token) > 0;
    }

    @Override public int recoverInterruptedInFlight(List<String> producers, String workerId, Instant now) {
        if (producers == null || producers.isEmpty()) { return 0; }
        Timestamp nowTs = Timestamp.from(now);
        return upd("UPDATE public.consent_outbox_events SET status = 'FAILED', claim_token = NULL, lease_expires_at"
                + " = NULL, next_attempt_at = ?, updated_at = ? WHERE status = 'IN_FLIGHT' AND producer_service = "
                + "ANY(?) AND (worker_id = ? OR lease_expires_at IS NULL OR lease_expires_at <= ?)",
                "Failed recovering interrupted IN_FLIGHT outbox rows",
                nowTs, nowTs, producers.toArray(String[]::new), workerId, nowTs);
    }

    @Override public List<OutboxEvent> findEvents(String tenantId, List<String> producers, String topic,
            List<OutboxStatus> statuses, UUID aggId, String driverRef, int limit) {
        StringBuilder sql = new StringBuilder("SELECT ").append(COLS)
                .append(" FROM public.consent_outbox_events WHERE tenant_id = ? AND producer_service = ANY(?)");
        List<Object> args = collectFilters(sql, tenantId, producers, topic, statuses, aggId, driverRef);
        sql.append(" ORDER BY sequence_no ASC LIMIT ?"); args.add(Math.max(1, Math.min(500, limit)));
        return queryList(sql.toString(), (ps, c) -> bindAll(c, ps, 1, args.toArray()), "Failed querying events");
    }

    @Override public OutboxStatusSummary getStatusSummary(String tenant, List<String> prod, UUID aggId, String drv) {
        StringBuilder sql = new StringBuilder("SELECT "
                + "COALESCE(SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END), 0) AS pending_cnt, "
                + "COALESCE(SUM(CASE WHEN status = 'IN_FLIGHT' THEN 1 ELSE 0 END), 0) AS in_flight_cnt, "
                + "COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed_cnt, "
                + "COALESCE(SUM(CASE WHEN status = 'DEAD_LETTER' THEN 1 ELSE 0 END), 0) AS dead_letter_cnt, "
                + "COALESCE(SUM(CASE WHEN status = 'PUBLISHED' THEN 1 ELSE 0 END), 0) AS published_cnt "
                + "FROM public.consent_outbox_events WHERE tenant_id = ? AND producer_service = ANY(?)");
        List<Object> args = collectFilters(sql, tenant, prod, null, null, aggId, drv);
        try (Connection conn = connectionSupplier.get(); PreparedStatement ps = conn.prepareStatement(sql.toString())) {
            bindAll(conn, ps, 1, args.toArray());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new OutboxStatusSummary(rs.getLong("pending_cnt"), rs.getLong("in_flight_cnt"),
                        rs.getLong("failed_cnt"), rs.getLong("dead_letter_cnt"), rs.getLong("published_cnt"))
                        : new OutboxStatusSummary(0L, 0L, 0L, 0L, 0L);
            }
        } catch (SQLException ex) { throw new IllegalStateException("Failed computing outbox status summary", ex); }
    }

    @Override public void close() { if (managedDataSource != null) { managedDataSource.close(); } }
    private List<OutboxEvent> queryList(String sql, SqlBinder binder, String errMsg) {
        try (Connection conn = connectionSupplier.get(); PreparedStatement ps = conn.prepareStatement(sql)) {
            binder.bind(ps, conn); List<OutboxEvent> rows = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) { while (rs.next()) { rows.add(mapRow(rs)); } }
            return List.copyOf(rows);
        } catch (SQLException ex) { throw new IllegalStateException(errMsg, ex); }
    }
    private int upd(String sql, String errMsg, Object... vals) {
        try (Connection conn = connectionSupplier.get(); PreparedStatement ps = conn.prepareStatement(sql)) {
            bindAll(conn, ps, 1, vals); return ps.executeUpdate();
        } catch (SQLException ex) { throw new IllegalStateException(errMsg, ex); }
    }

    private static void bindAll(Connection c, PreparedStatement ps, int start, Object... vals) throws SQLException {
        for (int i = 0; i < vals.length; i++) {
            if (vals[i] == null) { ps.setNull(start + i, Types.VARCHAR); }
            else if (vals[i] instanceof String[] sa) {
                Array a = c.createArrayOf("varchar", sa); ps.setArray(start + i, a);
            } else { ps.setObject(start + i, vals[i]); }
        }
    }

    private static List<Object> collectFilters(StringBuilder sql, String tenantId, List<String> producers,
            String topic, List<OutboxStatus> statuses, UUID aggId, String driverRef) {
        List<Object> args = new ArrayList<>(List.of(
                tenantId.trim().toLowerCase(Locale.ROOT), producers.toArray(String[]::new)));
        if (topic != null && !topic.isBlank()) { sql.append(" AND topic = ?"); args.add(topic.trim()); }
        if (statuses != null && !statuses.isEmpty()) {
            sql.append(" AND status = ANY(?)"); args.add(statuses.stream().map(Enum::name).toArray(String[]::new));
        }
        if (aggId != null) { sql.append(" AND aggregate_id = ?"); args.add(aggId); }
        if (driverRef != null && !driverRef.isBlank()) {
            sql.append(" AND driver_ref = ?"); args.add(driverRef.trim());
        }
        return args;
    }

    private static Instant ts(Timestamp t) { return t == null ? null : t.toInstant(); }
    private static OutboxEvent mapRow(ResultSet rs) throws SQLException {
        return new OutboxEvent(rs.getObject("outbox_id", UUID.class), rs.getLong("sequence_no"),
                rs.getString("producer_service"), rs.getString("tenant_id"), rs.getString("driver_ref"),
                rs.getString("aggregate_type"), rs.getObject("aggregate_id", UUID.class),
                rs.getLong("aggregate_version"), rs.getObject("event_id", UUID.class), rs.getString("event_type"),
                rs.getString("topic"), rs.getString("partition_key"), rs.getString("payload_json"),
                rs.getString("headers_json"), rs.getString("correlation_id"), rs.getString("traceparent"),
                OutboxStatus.valueOf(rs.getString("status")), rs.getString("worker_id"),
                rs.getObject("claim_token", UUID.class), ts(rs.getTimestamp("claimed_at")),
                ts(rs.getTimestamp("lease_expires_at")), rs.getInt("attempts"), rs.getInt("max_attempts"),
                ts(rs.getTimestamp("next_attempt_at")), ts(rs.getTimestamp("published_at")),
                rs.getObject("kafka_partition", Integer.class), rs.getObject("kafka_offset", Long.class),
                rs.getString("last_error"), ts(rs.getTimestamp("created_at")), ts(rs.getTimestamp("updated_at")));
    }
}
