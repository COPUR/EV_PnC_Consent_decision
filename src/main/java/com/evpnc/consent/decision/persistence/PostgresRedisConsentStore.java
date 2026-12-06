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

    private static final String DEBIT_SPEND_CAP_LUA =
            "local cap = tonumber(redis.call('GET', KEYS[1])); "
                    + "if not cap then return 1 end; "
                    + "local amt = tonumber(ARGV[1]); "
                    + "local cur = tonumber(redis.call('GET', KEYS[2]) or '0'); "
                    + "if cur + amt > cap then return 0 end; "
                    + "redis.call('INCRBY', KEYS[2], amt); "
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
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed initializing PostgreSQL schema", ex);
        }
    }

    public SafeguardProjection saveSafeguard(SafeguardProjection safeguard) {
        SafeguardProjection stored = readModelStore.upsertSafeguard(safeguard);
        if (!databaseUrl.isBlank()) {
            String sql = "INSERT INTO consent_safeguards ("
                    + "safeguard_id, tenant_id, version, hub_id, destination_country, mechanism, status, "
                    + "board_notification_ref, effective_from, expires_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    + "ON CONFLICT (safeguard_id) DO UPDATE SET "
                    + "version = EXCLUDED.version, status = EXCLUDED.status, "
                    + "expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at";
            try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setObject(1, stored.safeguardId());
                ps.setString(2, stored.tenantId());
                ps.setLong(3, stored.version());
                ps.setString(4, stored.hubId());
                ps.setString(5, stored.destinationCountry());
                ps.setString(6, stored.mechanism());
                ps.setString(7, stored.status().name());
                ps.setString(8, stored.boardNotificationRef());
                ps.setObject(9, stored.effectiveFrom() == null ? null : java.sql.Timestamp.from(
                        stored.effectiveFrom()));
                ps.setObject(10, stored.expiresAt() == null ? null : java.sql.Timestamp.from(stored.expiresAt()));
                ps.setObject(11, java.sql.Timestamp.from(stored.updatedAt()));
                ps.executeUpdate();
            } catch (SQLException ex) {
                throw new IllegalStateException("Failed persisting safeguard in PostgreSQL", ex);
            }
        }
        return stored;
    }

    public GrantRecord saveGrant(GrantRecord record) {
        GrantProjection storedProj = readModelStore.upsertGrant(record.projection());
        GrantRecord stored = new GrantRecord(
                storedProj,
                record.mandateId(),
                record.emaid(),
                record.spendCapMinor(),
                record.receiptJws());
        grantRecords.put(storedProj.grantId(), stored);
        setSpendCap(storedProj.tenantId(), storedProj.driverRef(), stored.spendCapMinor());

        if (!databaseUrl.isBlank()) {
            String sql = "INSERT INTO consent_grants ("
                    + "grant_id, mandate_id, tenant_id, version, driver_ref, hub_id, purposes, data_categories, "
                    + "status, safeguard_id, emaid, spend_cap_minor, receipt_jws, granted_at, expires_at, "
                    + "revoked_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    + "ON CONFLICT (grant_id) DO UPDATE SET "
                    + "version = EXCLUDED.version, status = EXCLUDED.status, "
                    + "revoked_at = EXCLUDED.revoked_at, updated_at = EXCLUDED.updated_at";
            try (Connection conn = openConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setObject(1, storedProj.grantId());
                ps.setString(2, stored.mandateId());
                ps.setString(3, storedProj.tenantId());
                ps.setLong(4, storedProj.version());
                ps.setString(5, storedProj.driverRef());
                ps.setString(6, storedProj.hubId());
                ps.setString(7, String.join(",", storedProj.purposes()));
                ps.setString(8, String.join(",", storedProj.dataCategories()));
                ps.setString(9, storedProj.status().name());
                ps.setObject(10, storedProj.safeguardId());
                ps.setString(11, stored.emaid());
                ps.setLong(12, stored.spendCapMinor());
                ps.setString(13, stored.receiptJws());
                ps.setObject(14, java.sql.Timestamp.from(storedProj.grantedAt()));
                ps.setObject(15, storedProj.expiresAt() == null ? null : java.sql.Timestamp.from(
                        storedProj.expiresAt()));
                ps.setObject(16, storedProj.revokedAt() == null ? null : java.sql.Timestamp.from(
                        storedProj.revokedAt()));
                ps.setObject(17, java.sql.Timestamp.from(storedProj.updatedAt()));
                ps.executeUpdate();
            } catch (SQLException ex) {
                throw new IllegalStateException("Failed persisting consent grant in PostgreSQL", ex);
            }
        }
        return stored;
    }

    public Optional<GrantRecord> findGrant(UUID grantId) {
        return Optional.ofNullable(grantRecords.get(grantId));
    }

    public Optional<GrantRecord> findActiveGrant(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode) {
        return readModelStore.findLatestGrant(tenantId, driverRef, hubId, purposeCode)
                .map(gp -> grantRecords.get(gp.grantId()));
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

    private Connection openConnection() throws SQLException {
        return connectionSupplier.get();
    }

    private static JedisPool createJedisPool(String redisUrl) {
        if (redisUrl == null || redisUrl.isBlank()) {
            return null;
        }
        return new JedisPool(URI.create(redisUrl));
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
