package com.evpnc.consent.decision.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Proxy;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class PostgresOutboxRepositoryTest {

    @Test void initializesSchemaInsertsClaimsUpdatesQueriesAndWrapsErrors() {
        List<String> sqls = new ArrayList<>();
        UUID oid = UUID.randomUUID(), aid = UUID.randomUUID(), tok = UUID.randomUUID();
        UUID eid = DeterministicEventId.forDecisionLogged("tr-01", aid);
        Instant now = Instant.parse("2026-12-06T12:00:00Z"); AtomicInteger rsMode = new AtomicInteger(1);
        PostgresOutboxRepository repo = new PostgresOutboxRepository(
                () -> stubConn(sqls, rsMode, oid, aid, eid, tok, now));
        repo.initializeSchema();
        assertThat(sqls).hasSize(8); assertThat(sqls.getFirst()).contains("pg_advisory_xact_lock");
        OutboxEvent ev = OutboxEvent.pending("consent-decision", "tr-01", "drv-1", "CONSENT_DECISION", aid, eid,
                "DecisionLogged", "ev.consent.decision-logged.v1", "tr-01:drv-1", "{}", "{}", "corr-1",
                "00-11-22-01", 0, now);
        assertThat(repo.insertIdempotent(ev).eventId()).isEqualTo(eid);
        rsMode.set(0); assertThat(repo.insertIdempotent(ev).outboxId()).isEqualTo(oid);
        rsMode.set(1);
        assertThat(repo.claimBatch(List.of(), 10, Duration.ofSeconds(5), "w1", tok, now, false)).isEmpty();
        assertThat(repo.claimBatch(List.of("consent-decision"), 10, Duration.ofSeconds(5), "w1", tok, now, false)
                .size() + repo.claimBatch(List.of("consent-decision"), 10, Duration.ofSeconds(5), "w1", tok, now, true)
                .size()).isEqualTo(2);
        assertThat(repo.markPublished(oid, tok, now, 0, 42L)
                && repo.markFailed(oid, tok, "err", now.plusSeconds(1), now)
                && repo.releaseUnattemptedToPending(oid, tok, now, now)).isTrue();
        assertThat(repo.recoverInterruptedInFlight(List.of(), "w1", now)).isZero();
        assertThat(repo.recoverInterruptedInFlight(List.of("consent-decision"), "w1", now)).isEqualTo(1);
        assertThat(repo.findEvents("tr-01", List.of("consent-decision"), "ev.consent.decision-logged.v1",
                List.of(OutboxStatus.PENDING), aid, "drv-1", 10)).hasSize(1);
        assertThat(repo.findEvents("tr-01", List.of("consent-decision"), null, List.of(), null, null, 5)).hasSize(1);
        var sum = repo.getStatusSummary("tr-01", List.of("consent-decision"), aid, "drv-1");
        assertThat(sum.pendingCount()).isEqualTo(2L); assertThat(sum.unpublishedCount()).isEqualTo(4L);
        repo.close();
        assertThatThrownBy(() -> new PostgresOutboxRepository("", "", "")).isInstanceOf(IllegalStateException.class);
        PostgresOutboxRepository fail = new PostgresOutboxRepository(() -> { throw new SQLException("db down"); });
        List.<Runnable>of(fail::initializeSchema, () -> fail.insertIdempotent(ev),
                () -> fail.claimBatch(List.of("consent-decision"), 1, Duration.ofSeconds(5), "w", aid, now, false),
                () -> fail.markPublished(aid, aid, now, 0, 1L), () -> fail.markFailed(aid, aid, "e", now, now),
                () -> fail.releaseUnattemptedToPending(aid, aid, now, now),
                () -> fail.recoverInterruptedInFlight(List.of("consent-decision"), "w", now),
                () -> fail.findEvents("tr-01", List.of("consent-decision"), null, List.of(), null, null, 10),
                () -> fail.getStatusSummary("tr-01", List.of("consent-decision"), null, null))
                .forEach(op -> assertThatThrownBy(op::run).isInstanceOf(IllegalStateException.class));
    }

    private static Connection stubConn(
            List<String> sqls, AtomicInteger rsMode, UUID oid, UUID aid, UUID eid, UUID tok, Instant now) {
        ClassLoader cl = PostgresOutboxRepositoryTest.class.getClassLoader();
        AtomicInteger rows = new AtomicInteger(0);
        ResultSet rs = (ResultSet) Proxy.newProxyInstance(cl, new Class<?>[] {ResultSet.class}, (p, m, a) -> switch (
                m.getName()) {
            case "next" -> rsMode.get() == 0 ? rsMode.getAndSet(1) > 0 : rows.getAndIncrement() == 0;
            case "getObject" -> switch (String.valueOf(a[0])) {
                case "outbox_id" -> oid; case "aggregate_id" -> aid; case "event_id" -> eid;
                case "claim_token" -> tok; case "kafka_partition" -> 0; case "kafka_offset" -> 1L; default -> null;
            };
            case "getString" -> switch (String.valueOf(a[0])) {
                case "producer_service" -> "consent-decision"; case "tenant_id" -> "tr-01";
                case "aggregate_type" -> "CONSENT_DECISION"; case "status" -> "PENDING"; default -> "{}";
            };
            case "getLong" -> "pending_cnt".equals(String.valueOf(a[0])) ? 2L : 1L;
            case "getInt" -> 1; case "getTimestamp" -> Timestamp.from(now); default -> def(m.getReturnType());
        });
        PreparedStatement ps = (PreparedStatement) Proxy.newProxyInstance(cl, new Class<?>[] {PreparedStatement.class},
                (p, m, a) -> "executeUpdate".equals(m.getName()) ? 1
                        : ("executeQuery".equals(m.getName()) ? getRs(rows, rs) : def(m.getReturnType())));
        Statement st = (Statement) Proxy.newProxyInstance(cl, new Class<?>[] {Statement.class}, (p, m, a) ->
                "execute".equals(m.getName()) ? sqls.add(String.valueOf(a[0])) : def(m.getReturnType()));
        Array arr = (Array) Proxy.newProxyInstance(cl, new Class<?>[] {Array.class}, (p, m, a) -> null);
        return (Connection) Proxy.newProxyInstance(cl, new Class<?>[] {Connection.class}, (p, m, a) -> switch (
                m.getName()) {
            case "createStatement" -> st; case "prepareStatement" -> { sqls.add(String.valueOf(a[0])); yield ps; }
            case "createArrayOf" -> arr; case "getAutoCommit" -> true; default -> def(m.getReturnType());
        });
    }
    private static ResultSet getRs(AtomicInteger rows, ResultSet rs) { rows.set(0); return rs; }
    private static Object def(Class<?> t) { return t == boolean.class ? false : (t.isPrimitive() ? 0 : null); }
}
