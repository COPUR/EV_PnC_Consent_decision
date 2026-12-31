package com.evpnc.consent.decision.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.HealthProbe;
import com.evpnc.consent.decision.config.DecisionConfiguration;
import com.sun.net.httpserver.HttpServer;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link PostgresRevocationAuditStore} and durable mode of
 * {@link ImmutableRevocationAuditLedger} verifying append-only PostgreSQL DDL,
 * tenant advisory locking, SHA-256 hash chaining across pods, non-destructive clear(),
 * and SQL rollback / fail-closed error handling.
 */
class PostgresRevocationAuditStoreTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final Instant NOW = Instant.parse("2026-12-30T21:00:00Z");

    @Test
    void initializesAppendOnlySchemaAppendsChainedEntriesQueriesAndPreservesImmutabilityOnClear() {
        List<String> executedSql = new ArrayList<>();
        List<RevocationAuditEntry> tableRows = new ArrayList<>();
        AtomicInteger commits = new AtomicInteger();

        PostgresRevocationAuditStore store = new PostgresRevocationAuditStore(
                () -> fakePostgresConnection(executedSql, tableRows, commits, null, false));
        store.initializeSchema();

        assertThat(executedSql).hasSize(5);
        assertThat(executedSql.get(0)).contains("pg_advisory_xact_lock");
        assertThat(executedSql.get(1))
                .contains("CREATE TABLE IF NOT EXISTS public.revocation_audit_ledger")
                .contains("uq_revocation_audit_tenant_seq")
                .contains("uq_revocation_audit_tenant_prev")
                .contains("uq_revocation_audit_entry_hash");
        assertThat(executedSql.get(3)).contains("forbid_revocation_audit_mutation");
        assertThat(executedSql.get(4))
                .contains("BEFORE UPDATE OR DELETE")
                .contains("BEFORE TRUNCATE")
                .contains("trg_forbid_revocation_audit_truncate");
        assertThat(commits.get()).isEqualTo(1);

        ImmutableRevocationAuditLedger podALedger = new ImmutableRevocationAuditLedger(store);
        ImmutableRevocationAuditLedger podBLedger = new ImmutableRevocationAuditLedger(store);
        assertThat(podALedger.isDurable()).isTrue();
        assertThat(new ImmutableRevocationAuditLedger().isDurable()).isFalse();

        UUID grant1 = UUID.randomUUID();
        UUID grant2 = UUID.randomUUID();
        Instant subMilliNow = Instant.parse("2026-12-30T21:00:00.123999999Z");
        RevocationAuditEntry first = podALedger.append(
                grant1, " TR-EVPNC-EMSP-01 ", "drv_pg_01", "hubject", "idem-pg-1", "USER_REVOKED", subMilliNow);
        RevocationAuditEntry second = podBLedger.append(
                grant2, TENANT, "drv_pg_02", "gireve", null, "OPERATOR_REVOKED", NOW.plusSeconds(5));

        assertThat(first.revokedAt()).isEqualTo(Instant.parse("2026-12-30T21:00:00.123Z"));
        assertThat(first.sequence()).isEqualTo(1L);
        assertThat(first.previousHash()).isEqualTo(ImmutableRevocationAuditLedger.GENESIS_HASH);
        assertThat(second.sequence()).isEqualTo(2L);
        assertThat(second.previousHash()).isEqualTo(first.entryHash());
        assertThat(second.idempotencyKey()).isEmpty();
        assertThat(commits.get()).isEqualTo(3);

        // Pod B reads Pod A's entry and verifies the full tenant hash chain durably.
        assertThat(podBLedger.entriesForTenant(TENANT)).containsExactly(first, second);
        assertThat(podBLedger.entriesForGrant(TENANT, grant1)).containsExactly(first);
        assertThat(podBLedger.entriesForGrant(TENANT, grant2)).containsExactly(second);
        assertThat(podBLedger.verifyChain(TENANT)).isTrue();

        // clear() must never wipe durable PostgreSQL audit records.
        podALedger.clear();
        assertThat(podALedger.entriesForTenant(TENANT)).containsExactly(first, second);

        // Runtime SQL statements never perform UPDATE or DELETE on revocation_audit_ledger.
        List<String> runtimeSql = executedSql.subList(5, executedSql.size());
        assertThat(runtimeSql).anyMatch(sql -> sql.contains("pg_advisory_xact_lock"));
        assertThat(runtimeSql).anyMatch(sql -> sql.startsWith("INSERT INTO public.revocation_audit_ledger"));
        assertThat(runtimeSql).noneMatch(sql -> sql.toUpperCase().startsWith("UPDATE "));
        assertThat(runtimeSql).noneMatch(sql -> sql.toUpperCase().startsWith("DELETE "));
        assertThat(runtimeSql).noneMatch(sql -> sql.toUpperCase().startsWith("TRUNCATE "));

        podALedger.close();
    }

    @Test
    void rollsBackOnWriteFailureWrapsSqlExceptionsAndValidatesConfigFailClosed() {
        assertThatThrownBy(() -> new PostgresRevocationAuditStore("", "u", "p"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL required");

        AtomicBoolean rolledBack = new AtomicBoolean(false);
        List<String> sqls = new ArrayList<>();
        PostgresRevocationAuditStore insertFailStore = new PostgresRevocationAuditStore(
                () -> fakePostgresConnection(sqls, new ArrayList<>(), new AtomicInteger(), rolledBack, true));

        assertThatThrownBy(() -> insertFailStore.append(
                UUID.randomUUID(), TENANT, "drv_fail", "hubject", "k-fail", "FAIL_TEST", NOW))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Failed appending revocation audit entry");
        assertThat(rolledBack.get()).isTrue();

        PostgresRevocationAuditStore downStore = new PostgresRevocationAuditStore(() -> {
            throw new SQLException("database unavailable");
        });
        assertThatThrownBy(downStore::initializeSchema)
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> downStore.append(
                UUID.randomUUID(), TENANT, "drv", "hubject", "k", "R", NOW))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> downStore.findByTenant(TENANT))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> downStore.findByTenantAndGrant(TENANT, UUID.randomUUID()))
                .isInstanceOf(IllegalStateException.class);
        downStore.close();

        DecisionConfiguration cfg = new DecisionConfiguration();
        try (ImmutableRevocationAuditLedger local = cfg.immutableRevocationAuditLedger(
                "", "", "", true, "", "", "", false, "local")) {
            assertThat(local.isDurable()).isFalse();
        }
        assertThatThrownBy(() -> cfg.immutableRevocationAuditLedger(
                "", "", "", true, "", "", "", true, "local"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL required");
        assertThatThrownBy(() -> cfg.immutableRevocationAuditLedger(
                "", "", "", true, "", "", "", false, "production"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL required");
        assertThatThrownBy(() -> cfg.immutableRevocationAuditLedger(
                "", "", "", false,
                "jdbc:postgresql://pg:5432/consent", "grant_writer", "pw", true, "production"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("REVOCATION_AUDIT_DATABASE_USER");
        assertThatThrownBy(() -> cfg.immutableRevocationAuditLedger(
                "jdbc:postgresql://pg:5432/consent?sslmode=require", "grant_writer", "pw", false,
                "jdbc:postgresql://pg:5432/consent", "grant_writer", "pw", true, "production"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("REVOCATION_AUDIT_DATABASE_USER");
    }

    @Test
    void distrolessHealthProbeChecksReadinessEndpointAndPortDefaults() throws Exception {
        assertThat(HealthProbe.parsePort(null)).isEqualTo(8080);
        assertThat(HealthProbe.parsePort(" ")).isEqualTo(8080);
        assertThat(HealthProbe.parsePort("invalid")).isEqualTo(8080);
        assertThat(HealthProbe.parsePort("70000")).isEqualTo(8080);
        assertThat(HealthProbe.parsePort("18100")).isEqualTo(18100);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/up", ex -> {
            byte[] body = "{\"status\":\"UP\"}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.createContext("/down", ex -> {
            byte[] body = "{\"status\":\"OUT_OF_SERVICE\"}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(503, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            assertThat(HealthProbe.probe(URI.create("http://127.0.0.1:" + port + "/up"))).isTrue();
            assertThat(HealthProbe.probe(URI.create("http://127.0.0.1:" + port + "/down"))).isFalse();
        } finally {
            server.stop(0);
        }
        assertThat(HealthProbe.probe(URI.create("http://127.0.0.1:1/unreachable"))).isFalse();
    }

    private static Connection fakePostgresConnection(
            List<String> executedSql,
            List<RevocationAuditEntry> tableRows,
            AtomicInteger commits,
            AtomicBoolean rolledBack,
            boolean failInsert) {
        ClassLoader cl = PostgresRevocationAuditStoreTest.class.getClassLoader();
        Statement st = (Statement) Proxy.newProxyInstance(
                cl,
                new Class<?>[] {Statement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "execute" -> {
                        executedSql.add(String.valueOf(args[0]));
                        yield true;
                    }
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });

        return (Connection) Proxy.newProxyInstance(
                cl,
                new Class<?>[] {Connection.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "createStatement" -> st;
                    case "prepareStatement" -> {
                        String sql = String.valueOf(args[0]);
                        executedSql.add(sql);
                        yield fakePreparedStatement(sql, tableRows, failInsert);
                    }
                    case "getAutoCommit" -> true;
                    case "commit" -> {
                        commits.incrementAndGet();
                        yield null;
                    }
                    case "rollback" -> {
                        if (rolledBack != null) {
                            rolledBack.set(true);
                        }
                        yield null;
                    }
                    case "setAutoCommit", "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static PreparedStatement fakePreparedStatement(
            String sql,
            List<RevocationAuditEntry> tableRows,
            boolean failInsert) {
        ClassLoader cl = PostgresRevocationAuditStoreTest.class.getClassLoader();
        Map<Integer, Object> params = new ConcurrentHashMap<>();
        return (PreparedStatement) Proxy.newProxyInstance(
                cl,
                new Class<?>[] {PreparedStatement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "setObject", "setString", "setLong", "setTimestamp" -> {
                        params.put((Integer) args[0], args[1]);
                        yield null;
                    }
                    case "execute" -> true;
                    case "executeUpdate" -> {
                        if (failInsert) {
                            throw new SQLException("simulated unique violation");
                        }
                        tableRows.add(new RevocationAuditEntry(
                                (UUID) params.get(1),
                                (Long) params.get(2),
                                (UUID) params.get(3),
                                (String) params.get(4),
                                (String) params.get(5),
                                (String) params.get(6),
                                (String) params.get(7),
                                (String) params.get(8),
                                ((Timestamp) params.get(9)).toInstant(),
                                (String) params.get(10),
                                (String) params.get(11)));
                        yield 1;
                    }
                    case "executeQuery" -> {
                        if (sql.contains("ORDER BY sequence_no DESC LIMIT 1")) {
                            String tenant = String.valueOf(params.get(1));
                            List<RevocationAuditEntry> matching = tableRows.stream()
                                    .filter(e -> e.tenantId().equals(tenant))
                                    .toList();
                            List<RevocationAuditEntry> tip = matching.isEmpty()
                                    ? List.of()
                                    : List.of(matching.get(matching.size() - 1));
                            yield resultSetOf(tip);
                        }
                        if (sql.contains("AND grant_id = ?")) {
                            String tenant = String.valueOf(params.get(1));
                            UUID grantId = (UUID) params.get(2);
                            List<RevocationAuditEntry> matching = tableRows.stream()
                                    .filter(e -> e.tenantId().equals(tenant) && e.grantId().equals(grantId))
                                    .toList();
                            yield resultSetOf(matching);
                        }
                        String tenant = String.valueOf(params.get(1));
                        List<RevocationAuditEntry> matching = tableRows.stream()
                                .filter(e -> e.tenantId().equals(tenant))
                                .toList();
                        yield resultSetOf(matching);
                    }
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static ResultSet resultSetOf(List<RevocationAuditEntry> rows) {
        ClassLoader cl = PostgresRevocationAuditStoreTest.class.getClassLoader();
        AtomicInteger cursor = new AtomicInteger(-1);
        return (ResultSet) Proxy.newProxyInstance(
                cl,
                new Class<?>[] {ResultSet.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "next" -> cursor.incrementAndGet() < rows.size();
                    case "getObject" -> {
                        RevocationAuditEntry row = rows.get(cursor.get());
                        yield "entry_id".equals(String.valueOf(args[0])) ? row.entryId() : row.grantId();
                    }
                    case "getLong" -> rows.get(cursor.get()).sequence();
                    case "getString" -> {
                        RevocationAuditEntry row = rows.get(cursor.get());
                        yield switch (String.valueOf(args[0])) {
                            case "tenant_id" -> row.tenantId();
                            case "driver_ref" -> row.driverRef();
                            case "hub_id" -> row.hubId();
                            case "idempotency_key" -> row.idempotencyKey();
                            case "reason" -> row.reason();
                            case "previous_hash" -> row.previousHash();
                            case "entry_hash" -> row.entryHash();
                            default -> "";
                        };
                    }
                    case "getTimestamp" -> Timestamp.from(rows.get(cursor.get()).revokedAt());
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static Object defaultReturn(Class<?> returnType) {
        if (returnType == boolean.class) {
            return false;
        }
        if (returnType == int.class || returnType == long.class) {
            return 0;
        }
        return null;
    }
}
