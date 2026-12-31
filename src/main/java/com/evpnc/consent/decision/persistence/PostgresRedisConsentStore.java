package com.evpnc.consent.decision.persistence;

import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.net.URI;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.JedisPoolConfig;

/**
 * Backing-service store persisting consent grants, signed ISO/IEC TS 27560 receipts, KVKK safeguards,
 * and consented charging sessions to PostgreSQL and Redis when configured via environment URLs.
 */
@Component
public class PostgresRedisConsentStore {

    /**
     * Supplies JDBC connections for PostgreSQL persistence.
     */
    @FunctionalInterface
    public interface ConnectionSupplier {
        Connection get() throws SQLException;
    }

    private static final int REDIS_TIMEOUT_MS = 250;

    private static final String DEBIT_SPEND_CAP_LUA =
            "local cap = tonumber(redis.call('GET', KEYS[1])); "
                    + "if not cap then return 1 end; "
                    + "local amt = tonumber(ARGV[1]); "
                    + "local cur = tonumber(redis.call('GET', KEYS[2]) or '0'); "
                    + "if cur + amt > cap then return 0 end; "
                    + "redis.call('INCRBY', KEYS[2], amt); "
                    + "return 1;";

    private static final String ACQUIRE_LOCK_LUA =
            "if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'PX', tonumber(ARGV[2])) then "
                    + "return 1 end; return 0;";

    private static final String RELEASE_LOCK_LUA =
            "if redis.call('GET', KEYS[1]) == ARGV[1] then "
                    + "return redis.call('DEL', KEYS[1]) else return 0 end;";

    private static final String UPSERT_REVOCATION_MARKER_LUA =
            "local cur = redis.call('GET', KEYS[1]); "
                    + "local nextTs = tonumber(ARGV[1]); "
                    + "if cur then "
                    + "local sep1 = string.find(cur, '|', 1, true); "
                    + "local sep2 = sep1 and string.find(cur, '|', sep1 + 1, true) or nil; "
                    + "if sep2 then "
                    + "local curTs = tonumber(string.sub(cur, sep2 + 1)) or 0; "
                    + "if curTs > nextTs then return 0 end; "
                    + "end; "
                    + "end; "
                    + "redis.call('SET', KEYS[1], ARGV[2]); "
                    + "return 1;";

    private final ConsentReadModelStore readModelStore;
    private final String databaseUrl;
    private final boolean databaseRequired;
    private final ConnectionSupplier connectionSupplier;
    private final HikariDataSource managedDataSource;
    private final JedisPool jedisPool;

    private final Map<UUID, GrantRecord> grantRecords = new ConcurrentHashMap<>();
    private final Map<String, Long> spendCapCache = new ConcurrentHashMap<>();
    private final Map<String, Long> spentCache = new ConcurrentHashMap<>();

    @Autowired
    public PostgresRedisConsentStore(
            ConsentReadModelStore readModelStore,
            @Value("${evpnc.storage.database-url:}") String databaseUrl,
            @Value("${evpnc.storage.database-user:}") String databaseUser,
            @Value("${evpnc.storage.database-password:}") String databasePassword,
            @Value("${evpnc.storage.database-required:false}") boolean databaseRequired,
            @Value("${evpnc.storage.redis-url:}") String redisUrl) {
        this.readModelStore = Objects.requireNonNull(readModelStore, "readModelStore must not be null");
        this.databaseUrl = databaseUrl == null ? "" : databaseUrl.trim();
        this.databaseRequired = databaseRequired;
        if (this.databaseUrl.isBlank()) {
            this.managedDataSource = null;
            this.connectionSupplier = () -> {
                throw new SQLException("DATABASE_URL is not configured");
            };
        } else {
            HikariConfig config = new HikariConfig();
            config.setJdbcUrl(this.databaseUrl);
            config.setUsername(databaseUser == null ? "" : databaseUser.trim());
            config.setPassword(databasePassword == null ? "" : databasePassword);
            config.setMaximumPoolSize(8);
            config.setMinimumIdle(1);
            config.setConnectionTimeout(5000L);
            config.setPoolName("con-decision-hikari");
            this.managedDataSource = new HikariDataSource(config);
            this.connectionSupplier = this.managedDataSource::getConnection;
        }
        this.jedisPool = createJedisPool(redisUrl == null ? "" : redisUrl.trim());
    }

    PostgresRedisConsentStore(
            ConsentReadModelStore readModelStore,
            String databaseUrl,
            boolean databaseRequired,
            ConnectionSupplier connectionSupplier,
            JedisPool jedisPool) {
        this.readModelStore = Objects.requireNonNull(readModelStore, "readModelStore must not be null");
        this.databaseUrl = databaseUrl == null ? "" : databaseUrl.trim();
        this.databaseRequired = databaseRequired;
        this.managedDataSource = null;
        this.connectionSupplier = Objects.requireNonNull(connectionSupplier, "connectionSupplier must not be null");
        this.jedisPool = jedisPool;
    }

    @PreDestroy
    public void close() {
        if (managedDataSource != null) {
            managedDataSource.close();
        }
        if (jedisPool != null) {
            jedisPool.close();
        }
    }

    @PostConstruct
    public void initializeAndHydrate() {
        if (databaseUrl.isBlank()) {
            if (databaseRequired) {
                throw new IllegalStateException("DATABASE_URL is required when DATABASE_REQUIRED=true");
            }
            return;
        }
        migrateSchema();
        hydrateReadModel();
    }

    public void migrateSchema() {
        if (databaseUrl.isBlank()) {
            return;
        }
        try (Connection conn = openConnection(); Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS consent_safeguards ("
                    + "safeguard_id UUID PRIMARY KEY, "
                    + "tenant_id VARCHAR(64) NOT NULL, "
                    + "version BIGINT NOT NULL, "
                    + "hub_id VARCHAR(64) NOT NULL, "
                    + "destination_country VARCHAR(16) NOT NULL, "
                    + "mechanism VARCHAR(64) NOT NULL, "
                    + "status VARCHAR(32) NOT NULL, "
                    + "board_notification_ref VARCHAR(128), "
                    + "effective_from TIMESTAMPTZ, "
                    + "expires_at TIMESTAMPTZ, "
                    + "updated_at TIMESTAMPTZ NOT NULL)");
            st.execute("CREATE TABLE IF NOT EXISTS consent_grants ("
                    + "grant_id UUID PRIMARY KEY, "
                    + "mandate_id VARCHAR(64) NOT NULL, "
                    + "tenant_id VARCHAR(64) NOT NULL, "
                    + "version BIGINT NOT NULL, "
                    + "driver_ref VARCHAR(128) NOT NULL, "
                    + "hub_id VARCHAR(64) NOT NULL, "
                    + "purposes TEXT NOT NULL, "
                    + "data_categories TEXT NOT NULL, "
                    + "status VARCHAR(32) NOT NULL, "
                    + "safeguard_id UUID, "
                    + "emaid VARCHAR(64) NOT NULL, "
                    + "spend_cap_minor BIGINT NOT NULL, "
                    + "receipt_jws TEXT NOT NULL, "
                    + "granted_at TIMESTAMPTZ NOT NULL, "
                    + "expires_at TIMESTAMPTZ, "
                    + "revoked_at TIMESTAMPTZ, "
                    + "updated_at TIMESTAMPTZ NOT NULL)");
            st.execute("CREATE TABLE IF NOT EXISTS charging_sessions ("
                    + "session_id UUID PRIMARY KEY, "
                    + "tenant_id VARCHAR(64) NOT NULL, "
                    + "grant_id UUID NOT NULL, "
                    + "decision_id UUID NOT NULL, "
                    + "driver_ref VARCHAR(128) NOT NULL, "
                    + "emaid VARCHAR(64) NOT NULL, "
                    + "amount_minor BIGINT NOT NULL, "
                    + "currency VARCHAR(8) NOT NULL, "
                    + "session_state VARCHAR(32) NOT NULL, "
                    + "created_at TIMESTAMPTZ NOT NULL)");
            st.execute("CREATE TABLE IF NOT EXISTS command_idempotency ("
                    + "cache_key VARCHAR(256) PRIMARY KEY, "
                    + "tenant_id VARCHAR(64) NOT NULL, "
                    + "fingerprint VARCHAR(512) NOT NULL, "
                    + "response_json TEXT NOT NULL, "
                    + "expires_at TIMESTAMPTZ NOT NULL, "
                    + "updated_at TIMESTAMPTZ NOT NULL)");
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed initializing PostgreSQL schema", ex);
        }
    }

    public SafeguardProjection saveSafeguard(SafeguardProjection safeguard) {
        Objects.requireNonNull(safeguard, "safeguard must not be null");
        if (!databaseUrl.isBlank()) {
            String sql = "INSERT INTO consent_safeguards ("
                    + "safeguard_id, tenant_id, version, hub_id, destination_country, mechanism, status, "
                    + "board_notification_ref, effective_from, expires_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    + "ON CONFLICT (safeguard_id) DO UPDATE SET "
                    + "version = EXCLUDED.version, hub_id = EXCLUDED.hub_id, "
                    + "destination_country = EXCLUDED.destination_country, mechanism = EXCLUDED.mechanism, "
                    + "status = EXCLUDED.status, board_notification_ref = EXCLUDED.board_notification_ref, "
                    + "effective_from = EXCLUDED.effective_from, expires_at = EXCLUDED.expires_at, "
                    + "updated_at = EXCLUDED.updated_at "
                    + "WHERE consent_safeguards.version < EXCLUDED.version "
                    + "OR (consent_safeguards.version = EXCLUDED.version "
                    + "AND consent_safeguards.status = 'ACTIVE' "
                    + "AND EXCLUDED.status <> 'ACTIVE')";
            try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setObject(1, safeguard.safeguardId());
                ps.setString(2, safeguard.tenantId());
                ps.setLong(3, safeguard.version());
                ps.setString(4, safeguard.hubId());
                ps.setString(5, safeguard.destinationCountry());
                ps.setString(6, safeguard.mechanism());
                ps.setString(7, safeguard.status().name());
                ps.setString(8, safeguard.boardNotificationRef());
                ps.setObject(9, safeguard.effectiveFrom() == null ? null : java.sql.Timestamp.from(
                        safeguard.effectiveFrom()));
                ps.setObject(10, safeguard.expiresAt() == null ? null : java.sql.Timestamp.from(
                        safeguard.expiresAt()));
                ps.setObject(11, java.sql.Timestamp.from(safeguard.updatedAt()));
                ps.executeUpdate();
            } catch (SQLException ex) {
                throw new IllegalStateException("Failed persisting safeguard in PostgreSQL", ex);
            }
        }
        return readModelStore.upsertSafeguard(safeguard);
    }

    public GrantRecord saveGrant(GrantRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        GrantProjection incoming = Objects.requireNonNull(record.projection(), "projection must not be null");
        Instant effectiveGrantedAt = incoming.grantedAt() == null ? incoming.updatedAt() : incoming.grantedAt();
        GrantRecord existing = grantRecords.get(incoming.grantId());
        if (existing != null && !existing.projection().tenantId().equals(incoming.tenantId())) {
            throw new IllegalArgumentException("grantId belongs to another tenant");
        }

        if (!databaseUrl.isBlank()) {
            String sql = "INSERT INTO consent_grants ("
                    + "grant_id, mandate_id, tenant_id, version, driver_ref, hub_id, purposes, data_categories, "
                    + "status, safeguard_id, emaid, spend_cap_minor, receipt_jws, granted_at, expires_at, "
                    + "revoked_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    + "ON CONFLICT (grant_id) DO UPDATE SET "
                    + "version = EXCLUDED.version, hub_id = EXCLUDED.hub_id, "
                    + "purposes = EXCLUDED.purposes, data_categories = EXCLUDED.data_categories, "
                    + "status = EXCLUDED.status, safeguard_id = EXCLUDED.safeguard_id, "
                    + "receipt_jws = EXCLUDED.receipt_jws, expires_at = EXCLUDED.expires_at, "
                    + "revoked_at = COALESCE(EXCLUDED.revoked_at, consent_grants.revoked_at), "
                    + "updated_at = EXCLUDED.updated_at "
                    + "WHERE consent_grants.tenant_id = EXCLUDED.tenant_id "
                    + "AND (consent_grants.version < EXCLUDED.version "
                    + "OR (consent_grants.version = EXCLUDED.version "
                    + "AND consent_grants.status <> 'REVOKED' "
                    + "AND EXCLUDED.status = 'REVOKED'))";
            try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setObject(1, incoming.grantId());
                ps.setString(2, record.mandateId());
                ps.setString(3, incoming.tenantId());
                ps.setLong(4, incoming.version());
                ps.setString(5, incoming.driverRef());
                ps.setString(6, incoming.hubId());
                ps.setString(7, String.join(",", incoming.purposes()));
                ps.setString(8, String.join(",", incoming.dataCategories()));
                ps.setString(9, incoming.status().name());
                ps.setObject(10, incoming.safeguardId());
                ps.setString(11, record.emaid());
                ps.setLong(12, record.spendCapMinor());
                ps.setString(13, record.receiptJws());
                ps.setObject(14, java.sql.Timestamp.from(effectiveGrantedAt));
                ps.setObject(15, incoming.expiresAt() == null ? null : java.sql.Timestamp.from(
                        incoming.expiresAt()));
                ps.setObject(16, incoming.revokedAt() == null ? null : java.sql.Timestamp.from(
                        incoming.revokedAt()));
                ps.setObject(17, java.sql.Timestamp.from(incoming.updatedAt()));
                ps.executeUpdate();
            } catch (SQLException ex) {
                throw new IllegalStateException("Failed persisting consent grant in PostgreSQL", ex);
            }
        }

        GrantProjection storedProj = readModelStore.upsertGrant(incoming);
        if (storedProj != incoming && existing != null) {
            return existing;
        }
        if (storedProj.status() == GrantStatus.REVOKED) {
            persistRedisRevocationMarker(storedProj);
        }
        GrantRecord stored = new GrantRecord(
                storedProj,
                record.mandateId(),
                record.emaid(),
                record.spendCapMinor(),
                record.receiptJws());
        grantRecords.put(storedProj.grantId(), stored);
        if (storedProj.status() == GrantStatus.ACTIVE) {
            setSpendCap(storedProj.tenantId(), storedProj.driverRef(), stored.spendCapMinor());
        }
        return stored;
    }

    public Optional<GrantRecord> findGrant(UUID grantId) {
        return Optional.ofNullable(grantRecords.get(grantId));
    }

    /**
     * Resolves a grant authoritatively from PostgreSQL when configured (preventing stale local
     * ACTIVE state across pods), falling back to the local cache when running without a database.
     */
    public Optional<GrantRecord> findGrantDurable(UUID grantId) {
        if (grantId == null) {
            return Optional.empty();
        }
        if (databaseUrl.isBlank()) {
            return Optional.ofNullable(grantRecords.get(grantId));
        }
        String sql = "SELECT * FROM consent_grants WHERE grant_id = ?";
        try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setObject(1, grantId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs == null || !rs.next()) {
                    return Optional.empty();
                }
                GrantProjection projection = new GrantProjection(
                        rs.getObject("grant_id", UUID.class),
                        rs.getString("tenant_id"),
                        rs.getLong("version"),
                        rs.getString("driver_ref"),
                        rs.getString("hub_id"),
                        splitCsv(rs.getString("purposes")),
                        splitCsv(rs.getString("data_categories")),
                        GrantStatus.valueOf(rs.getString("status")),
                        rs.getObject("safeguard_id", UUID.class),
                        toInstant(rs.getTimestamp("granted_at")),
                        toInstant(rs.getTimestamp("expires_at")),
                        toInstant(rs.getTimestamp("revoked_at")),
                        toInstant(rs.getTimestamp("updated_at")));
                GrantRecord hydrated = new GrantRecord(
                        projection,
                        rs.getString("mandate_id"),
                        rs.getString("emaid"),
                        rs.getLong("spend_cap_minor"),
                        rs.getString("receipt_jws"));
                readModelStore.upsertGrant(projection);
                grantRecords.put(projection.grantId(), hydrated);
                return Optional.of(hydrated);
            }
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed querying consent grant in PostgreSQL", ex);
        }
    }

    /**
     * Atomically transitions an ACTIVE grant at {@code expectedVersion} to REVOKED in PostgreSQL,
     * returning {@code false} when a concurrent pod already revoked or modified the grant.
     */
    public boolean revokeGrantAtomic(GrantRecord revokedRecord, long expectedVersion) {
        Objects.requireNonNull(revokedRecord, "revokedRecord must not be null");
        GrantProjection incoming = Objects.requireNonNull(
                revokedRecord.projection(), "projection must not be null");
        if (databaseUrl.isBlank()) {
            synchronized (grantRecords) {
                GrantRecord existing = grantRecords.get(incoming.grantId());
                if (existing == null
                        || !existing.projection().tenantId().equals(incoming.tenantId())
                        || existing.projection().status() != GrantStatus.ACTIVE
                        || existing.projection().version() != expectedVersion) {
                    return false;
                }
                saveGrant(revokedRecord);
                return true;
            }
        }
        String sql = "UPDATE consent_grants SET version = ?, status = 'REVOKED', "
                + "revoked_at = COALESCE(revoked_at, ?), updated_at = ? "
                + "WHERE grant_id = ? AND tenant_id = ? AND version = ? AND status = 'ACTIVE'";
        try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, incoming.version());
            ps.setObject(2, java.sql.Timestamp.from(incoming.revokedAt()));
            ps.setObject(3, java.sql.Timestamp.from(incoming.updatedAt()));
            ps.setObject(4, incoming.grantId());
            ps.setString(5, incoming.tenantId());
            ps.setLong(6, expectedVersion);
            if (ps.executeUpdate() == 0) {
                return false;
            }
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed revoking consent grant in PostgreSQL", ex);
        }
        GrantProjection storedProj = readModelStore.upsertGrant(incoming);
        persistRedisRevocationMarker(storedProj);
        grantRecords.put(storedProj.grantId(), new GrantRecord(
                storedProj,
                revokedRecord.mandateId(),
                revokedRecord.emaid(),
                revokedRecord.spendCapMinor(),
                revokedRecord.receiptJws()));
        return true;
    }

    public Optional<GrantRecord> findActiveGrant(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode) {
        return readModelStore.findLatestGrant(tenantId, driverRef, hubId, purposeCode)
                .filter(gp -> gp.status() == GrantStatus.ACTIVE)
                .filter(gp -> !readModelStore.isSupersededByRevocation(gp))
                .map(gp -> grantRecords.get(gp.grantId()));
    }

    public Optional<RevocationMarker> findRedisRevocationMarker(
            String tenantId,
            String driverRef,
            String purposeCode) {
        if (jedisPool == null || tenantId == null || driverRef == null || purposeCode == null) {
            return Optional.empty();
        }
        String key = revocationRedisKey(
                tenantId.trim().toLowerCase(Locale.ROOT),
                driverRef.trim(),
                purposeCode.trim().toUpperCase(Locale.ROOT));
        try (Jedis jedis = jedisPool.getResource()) {
            String raw = jedis.get(key);
            if (raw == null || raw.isBlank()) {
                return Optional.empty();
            }
            return Optional.of(parseRevocationMarker(raw));
        }
    }

    public boolean tryDebitSpendCap(String tenantId, String driverRef, long amountMinor) {
        if (amountMinor < 0) {
            return false;
        }
        String keyCap = "evpnc:cap:" + tenantId + ":" + driverRef;
        String keySpent = "evpnc:spent:" + tenantId + ":" + driverRef;
        if (jedisPool != null) {
            try (Jedis jedis = jedisPool.getResource()) {
                Object result = jedis.eval(
                        DEBIT_SPEND_CAP_LUA,
                        List.of(keyCap, keySpent),
                        List.of(Long.toString(amountMinor)));
                return Long.valueOf(1L).equals(result);
            }
        }
        long cap = spendCapCache.getOrDefault(keyCap, Long.MAX_VALUE);
        AtomicBoolean allowed = new AtomicBoolean(false);
        spentCache.compute(keySpent, (ignored, existing) -> {
            long current = existing == null ? 0L : existing;
            if (current + amountMinor > cap) {
                return current;
            }
            allowed.set(true);
            return current + amountMinor;
        });
        return allowed.get();
    }

    public void saveSession(
            UUID sessionId,
            String tenantId,
            UUID grantId,
            UUID decisionId,
            String driverRef,
            String emaid,
            long amountMinor,
            String currency,
            String sessionState,
            Instant createdAt) {
        if (databaseUrl.isBlank()) {
            return;
        }
        String sql = "INSERT INTO charging_sessions ("
                + "session_id, tenant_id, grant_id, decision_id, driver_ref, emaid, "
                + "amount_minor, currency, session_state, created_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setObject(1, sessionId);
            ps.setString(2, tenantId);
            ps.setObject(3, grantId);
            ps.setObject(4, decisionId);
            ps.setString(5, driverRef);
            ps.setString(6, emaid);
            ps.setLong(7, amountMinor);
            ps.setString(8, currency);
            ps.setString(9, sessionState);
            ps.setObject(10, java.sql.Timestamp.from(createdAt));
            ps.executeUpdate();
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed persisting charging session in PostgreSQL", ex);
        }
    }

    public void clearLocal() {
        grantRecords.clear();
        spendCapCache.clear();
        spentCache.clear();
    }

    private void setSpendCap(String tenantId, String driverRef, long spendCapMinor) {
        if (spendCapMinor <= 0) {
            return;
        }
        String keyCap = "evpnc:cap:" + tenantId + ":" + driverRef;
        String keySpent = "evpnc:spent:" + tenantId + ":" + driverRef;
        if (jedisPool != null) {
            try (Jedis jedis = jedisPool.getResource()) {
                jedis.set(keyCap, Long.toString(spendCapMinor));
                jedis.setnx(keySpent, "0");
            }
            return;
        }
        spendCapCache.put(keyCap, spendCapMinor);
    }

    private void hydrateReadModel() {
        try (Connection conn = openConnection()) {
            try (Statement st = conn.createStatement();
                    ResultSet rs = st.executeQuery("SELECT * FROM consent_safeguards")) {
                while (rs.next()) {
                    SafeguardProjection s = new SafeguardProjection(
                            rs.getObject("safeguard_id", UUID.class),
                            rs.getString("tenant_id"),
                            rs.getLong("version"),
                            rs.getString("hub_id"),
                            rs.getString("destination_country"),
                            rs.getString("mechanism"),
                            SafeguardStatus.valueOf(rs.getString("status")),
                            rs.getString("board_notification_ref"),
                            toInstant(rs.getTimestamp("effective_from")),
                            toInstant(rs.getTimestamp("expires_at")),
                            toInstant(rs.getTimestamp("updated_at")));
                    readModelStore.upsertSafeguard(s);
                }
            }
            try (Statement st = conn.createStatement();
                    ResultSet rs = st.executeQuery("SELECT * FROM consent_grants")) {
                while (rs.next()) {
                    GrantProjection g = new GrantProjection(
                            rs.getObject("grant_id", UUID.class),
                            rs.getString("tenant_id"),
                            rs.getLong("version"),
                            rs.getString("driver_ref"),
                            rs.getString("hub_id"),
                            splitCsv(rs.getString("purposes")),
                            splitCsv(rs.getString("data_categories")),
                            GrantStatus.valueOf(rs.getString("status")),
                            rs.getObject("safeguard_id", UUID.class),
                            toInstant(rs.getTimestamp("granted_at")),
                            toInstant(rs.getTimestamp("expires_at")),
                            toInstant(rs.getTimestamp("revoked_at")),
                            toInstant(rs.getTimestamp("updated_at")));
                    readModelStore.upsertGrant(g);
                    grantRecords.put(g.grantId(), new GrantRecord(
                            g,
                            rs.getString("mandate_id"),
                            rs.getString("emaid"),
                            rs.getLong("spend_cap_minor"),
                            rs.getString("receipt_jws")));
                }
            }
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed hydrating consent read model from PostgreSQL", ex);
        }
    }

    private void persistRedisRevocationMarker(GrantProjection revokedGrant) {
        if (jedisPool == null) {
            return;
        }
        Instant revAt = ConsentReadModelStore.effectiveRevokedAt(revokedGrant);
        long revMs = revAt.toEpochMilli();
        String payload = revokedGrant.grantId() + "|" + revokedGrant.version() + "|" + revMs;
        try (Jedis jedis = jedisPool.getResource()) {
            for (String purpose : revokedGrant.purposes()) {
                String key = revocationRedisKey(revokedGrant.tenantId(), revokedGrant.driverRef(), purpose);
                jedis.eval(UPSERT_REVOCATION_MARKER_LUA, List.of(key), List.of(Long.toString(revMs), payload));
            }
        }
    }

    public boolean hasDistributedIdempotencyBacking() {
        return jedisPool != null || !databaseUrl.isBlank();
    }

    public boolean tryAcquireIdempotencyLock(String cacheKey, String lockToken, long ttlMs) {
        if (jedisPool == null) {
            return true;
        }
        String key = "evpnc:idem:lock:" + cacheKey;
        try (Jedis jedis = jedisPool.getResource()) {
            Object res = jedis.eval(ACQUIRE_LOCK_LUA, List.of(key),
                    List.of(Objects.requireNonNull(lockToken), Long.toString(Math.max(100L, ttlMs))));
            return res instanceof Number num && num.longValue() == 1L;
        }
    }

    public void releaseIdempotencyLock(String cacheKey, String lockToken) {
        if (jedisPool == null) {
            return;
        }
        String key = "evpnc:idem:lock:" + cacheKey;
        try (Jedis jedis = jedisPool.getResource()) {
            jedis.eval(RELEASE_LOCK_LUA, List.of(key), List.of(Objects.requireNonNull(lockToken)));
        }
    }

    public Optional<StoredIdempotencyRecord> findCommandIdempotency(String cacheKey, Instant now) {
        if (jedisPool != null) {
            try (Jedis jedis = jedisPool.getResource()) {
                String raw = jedis.get("evpnc:idem:" + cacheKey);
                if (raw != null && !raw.isBlank()) {
                    StoredIdempotencyRecord parsed = parseIdempotencyValue(raw);
                    if (parsed != null && parsed.expiresAt().isAfter(now)) {
                        return Optional.of(parsed);
                    }
                }
            }
        }
        if (!databaseUrl.isBlank()) {
            String sql = "SELECT fingerprint, response_json, expires_at FROM command_idempotency "
                    + "WHERE cache_key = ? AND expires_at > ?";
            try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, cacheKey);
                ps.setObject(2, java.sql.Timestamp.from(now));
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(new StoredIdempotencyRecord(
                                rs.getString("fingerprint"),
                                rs.getString("response_json"),
                                toInstant(rs.getTimestamp("expires_at"))));
                    }
                }
            } catch (SQLException ex) {
                throw new IllegalStateException("Failed querying command idempotency in PostgreSQL", ex);
            }
        }
        return Optional.empty();
    }

    public void saveCommandIdempotency(
            String cacheKey,
            String tenantId,
            String fingerprint,
            String responseJson,
            Instant expiresAt,
            Instant now) {
        if (!databaseUrl.isBlank()) {
            String sql = "INSERT INTO command_idempotency "
                    + "(cache_key, tenant_id, fingerprint, response_json, expires_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?) "
                    + "ON CONFLICT (cache_key) DO UPDATE SET "
                    + "fingerprint = EXCLUDED.fingerprint, response_json = EXCLUDED.response_json, "
                    + "expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at "
                    + "WHERE command_idempotency.expires_at <= EXCLUDED.updated_at";
            try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, cacheKey);
                ps.setString(2, tenantId);
                ps.setString(3, fingerprint);
                ps.setString(4, responseJson);
                ps.setObject(5, java.sql.Timestamp.from(expiresAt));
                ps.setObject(6, java.sql.Timestamp.from(now));
                ps.executeUpdate();
            } catch (SQLException ex) {
                throw new IllegalStateException("Failed saving command idempotency in PostgreSQL", ex);
            }
        }
        if (jedisPool != null) {
            long ttlSec = Math.max(1L, expiresAt.getEpochSecond() - now.getEpochSecond());
            String encodedFp = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                    fingerprint.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            String value = expiresAt.toEpochMilli() + "|" + encodedFp + "|" + responseJson;
            try (Jedis jedis = jedisPool.getResource()) {
                jedis.setex("evpnc:idem:" + cacheKey, ttlSec, value);
            }
        }
    }

    private static StoredIdempotencyRecord parseIdempotencyValue(String raw) {
        int sep1 = raw.indexOf('|');
        if (sep1 <= 0) {
            return null;
        }
        int sep2 = raw.indexOf('|', sep1 + 1);
        if (sep2 <= sep1 + 1) {
            return null;
        }
        Instant exp = Instant.ofEpochMilli(Long.parseLong(raw.substring(0, sep1)));
        String fp = new String(
                java.util.Base64.getUrlDecoder().decode(raw.substring(sep1 + 1, sep2)),
                java.nio.charset.StandardCharsets.UTF_8);
        String json = raw.substring(sep2 + 1);
        return new StoredIdempotencyRecord(fp, json, exp);
    }

    private static String revocationRedisKey(String tenantId, String driverRef, String purposeCode) {
        return "evpnc:revoked:" + tenantId + ":" + driverRef + ":" + purposeCode;
    }

    private static RevocationMarker parseRevocationMarker(String raw) {
        String[] parts = raw.split("\\|");
        if (parts.length != 3) {
            throw new IllegalStateException("Malformed Redis revocation marker");
        }
        return new RevocationMarker(
                UUID.fromString(parts[0]),
                Long.parseLong(parts[1]),
                Instant.ofEpochMilli(Long.parseLong(parts[2])));
    }

    private Connection openConnection() throws SQLException {
        return connectionSupplier.get();
    }

    private static JedisPool createJedisPool(String redisUrl) {
        if (redisUrl == null || redisUrl.isBlank()) {
            return null;
        }
        JedisPoolConfig poolConfig = new JedisPoolConfig();
        return new JedisPool(poolConfig, URI.create(redisUrl), REDIS_TIMEOUT_MS, REDIS_TIMEOUT_MS);
    }

    private static Instant toInstant(java.sql.Timestamp ts) {
        return ts == null ? null : ts.toInstant();
    }

    private static Set<String> splitCsv(String csv) {
        return Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
    }

    /**
     * Durable cross-hub revocation marker stored in Redis.
     */
    public record RevocationMarker(UUID grantId, long version, Instant revokedAt) {
    }

    /**
     * Durable command idempotency record backed by Redis/PostgreSQL.
     */
    public record StoredIdempotencyRecord(String fingerprint, String responseJson, Instant expiresAt) {
    }

    /**
     * Persisted grant projection enriched with mandate, eMAID, spend cap, and ES256 signed receipt.
     */
    public record GrantRecord(
            GrantProjection projection,
            String mandateId,
            String emaid,
            long spendCapMinor,
            String receiptJws) {
    }
}
