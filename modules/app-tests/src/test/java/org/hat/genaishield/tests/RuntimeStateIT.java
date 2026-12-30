package org.hat.genaishield.tests;

import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.ports.out.AuditQueryPort;
import org.hat.genaishield.core.ports.out.CanaryRegistry;
import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.hat.genaishield.core.ports.out.TenantUsagePort;
import org.hat.genaishield.infra.adapters.out.JsonAuditLogAdapter;
import org.hat.genaishield.infra.adapters.out.state.JdbcAuditLogAdapter;
import org.hat.genaishield.infra.adapters.out.state.JdbcCanaryRegistry;
import org.hat.genaishield.infra.adapters.out.state.JdbcTenantPolicyRegistry;
import org.hat.genaishield.infra.adapters.out.state.JdbcTenantQuotaRegistry;
import org.hat.genaishield.infra.adapters.out.state.JdbcTenantUsage;
import org.hat.genaishield.infra.adapters.out.state.JdbcThreatStateStore;
import org.hat.genaishield.infra.adapters.out.state.RuntimeStateSchema;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What the service decides and learns while it runs is kept in the database. Each test builds
 * new adapters over the same database: a new adapter stands for a restart, two adapters side by
 * side stand for two instances. Runs as the ordinary role a deployment gives the API.
 */
@Testcontainers
class RuntimeStateIT {

    private static final String APP_USER = "genaishield_app";
    private static final String APP_PASSWORD = "runtime-state-test-only";
    private static final Duration NO_CACHE = Duration.ZERO;

    @Container
    static PostgreSQLContainer<?> pg = new PostgreSQLContainer<>("pgvector/pgvector:pg16")
            .withDatabaseName("genaishield")
            .withUsername("genaishield")
            .withPassword("genaishield")
            .withEnv("GENAISHIELD_APP_DB_USER", APP_USER)
            .withEnv("GENAISHIELD_APP_DB_PASSWORD", APP_PASSWORD)
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("../../docker/initdb").toAbsolutePath().normalize()),
                    "/docker-entrypoint-initdb.d/");

    private static JdbcTemplate jdbc;
    private static TransactionTemplate tx;

    @BeforeAll
    static void setUp() {
        DriverManagerDataSource ds = new DriverManagerDataSource(pg.getJdbcUrl(), APP_USER, APP_PASSWORD);
        jdbc = new JdbcTemplate(ds);
        tx = new TransactionTemplate(new DataSourceTransactionManager(ds));
        new RuntimeStateSchema(jdbc).install();
        // It runs at every start: twice must be harmless.
        new RuntimeStateSchema(jdbc).install();
    }

    private static TenantPolicyRegistry policies(Duration keepFor) {
        return new JdbcTenantPolicyRegistry(new TenantPolicyRegistry.TenantPolicy(2.0, 4.0, true),
                jdbc, tx, keepFor, Clock.systemUTC());
    }

    private static TenantQuotaRegistry quotas() {
        return new JdbcTenantQuotaRegistry(new TenantQuotaRegistry.TenantQuota(120, 100_000),
                jdbc, tx, NO_CACHE, Clock.systemUTC());
    }

    private static ThreatMonitor monitor(Clock clock) {
        return new ThreatMonitor(ThreatMonitor.Settings.defaults(), clock, new JdbcThreatStateStore(jdbc, tx), NO_CACHE);
    }

    private static ActorContext actor(String tenant, String user) {
        return new ActorContext(new Identity(user, tenant), Set.of("USER"));
    }

    @Test
    void a_policy_override_outlives_a_restart() {
        policies(NO_CACHE).update("policy-restart", new TenantPolicyRegistry.Patch(1.0, null, false));

        TenantPolicyRegistry afterRestart = policies(NO_CACHE);
        assertEquals(new TenantPolicyRegistry.TenantPolicy(1.0, 4.0, false), afterRestart.effective("policy-restart"));
        assertTrue(afterRestart.overrides().containsKey("policy-restart"));
        // A tenant with no override still gets the defaults of the configuration.
        assertEquals(afterRestart.defaults(), afterRestart.effective("policy-untouched"));
    }

    @Test
    void a_policy_change_keeps_the_same_rules_as_in_memory() {
        TenantPolicyRegistry registry = policies(NO_CACHE);
        assertThrows(IllegalArgumentException.class,
                () -> registry.update("policy-rules", new TenantPolicyRegistry.Patch(-1.0, null, null)));
        assertFalse(registry.overrides().containsKey("policy-rules"), "A refused change must leave no row.");
        // Warn can never pass block.
        TenantPolicyRegistry.TenantPolicy clamped =
                registry.update("policy-rules", new TenantPolicyRegistry.Patch(9.0, 3.0, null));
        assertTrue(clamped.moderationWarn() <= clamped.moderationBlock());
    }

    @Test
    void another_instance_sees_a_policy_change_once_its_copy_expires() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-01-01T00:00:00Z"));
        Clock clock = new Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };
        TenantPolicyRegistry other = new JdbcTenantPolicyRegistry(new TenantPolicyRegistry.TenantPolicy(2.0, 4.0, true),
                jdbc, tx, Duration.ofSeconds(5), clock);
        assertEquals(2.0, other.effective("policy-shared").moderationWarn());

        policies(NO_CACHE).update("policy-shared", new TenantPolicyRegistry.Patch(1.5, null, null));

        assertEquals(2.0, other.effective("policy-shared").moderationWarn(), "Still its copy, inside the delay.");
        now.set(now.get().plusSeconds(6));
        assertEquals(1.5, other.effective("policy-shared").moderationWarn());
    }

    @Test
    void two_partial_policy_changes_at_once_are_both_kept() throws Exception {
        TenantPolicyRegistry a = policies(NO_CACHE);
        TenantPolicyRegistry b = policies(NO_CACHE);
        for (int round = 0; round < 10; round++) {
            String tenant = "policy-race-" + round;
            double warn = 1.0 + round / 100.0;
            together(List.of(
                    () -> a.update(tenant, new TenantPolicyRegistry.Patch(warn, null, null)),
                    () -> b.update(tenant, new TenantPolicyRegistry.Patch(null, null, false))));
            TenantPolicyRegistry.TenantPolicy merged = policies(NO_CACHE).effective(tenant);
            assertEquals(warn, merged.moderationWarn(), "round " + round);
            assertFalse(merged.rejectPoisonedDocuments(), "round " + round);
        }
    }

    @Test
    void a_quota_override_outlives_a_restart_and_zero_is_kept() {
        quotas().update("quota-restart", new TenantQuotaRegistry.Patch(0, null));

        TenantQuotaRegistry afterRestart = quotas();
        assertEquals(new TenantQuotaRegistry.TenantQuota(0, 100_000), afterRestart.effective("quota-restart"));
        assertThrows(IllegalArgumentException.class,
                () -> afterRestart.update("quota-restart", new TenantQuotaRegistry.Patch(-1, null)));
    }

    @Test
    void a_canary_is_the_same_after_a_restart_and_on_every_instance() {
        CanaryRegistry first = new JdbcCanaryRegistry(jdbc, NO_CACHE, Clock.systemUTC());
        CanaryRegistry.Canary created = first.register("canary-tenant");

        CanaryRegistry afterRestart = new JdbcCanaryRegistry(jdbc, NO_CACHE, Clock.systemUTC());
        assertEquals(created, afterRestart.forTenant("canary-tenant").orElseThrow());
        assertEquals(created, afterRestart.register("canary-tenant"), "Registering again must not replace the marker.");
        assertTrue(afterRestart.all().contains(created));

        assertTrue(afterRestart.forget("canary-tenant"));
        assertTrue(first.forTenant("canary-tenant").isEmpty());
        assertFalse(first.forget("canary-tenant"));
    }

    @Test
    void two_instances_starting_together_agree_on_one_canary() throws Exception {
        CanaryRegistry a = new JdbcCanaryRegistry(jdbc, NO_CACHE, Clock.systemUTC());
        CanaryRegistry b = new JdbcCanaryRegistry(jdbc, NO_CACHE, Clock.systemUTC());
        List<CanaryRegistry.Canary> got = together(List.of(
                () -> a.register("canary-race"), () -> b.register("canary-race")));
        assertEquals(got.get(0), got.get(1));
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM gs_canary WHERE tenant_id = 'canary-race'", Integer.class));
    }

    @Test
    void audit_events_outlive_a_restart_and_stay_inside_their_tenant() {
        JdbcAuditLogAdapter writer = new JdbcAuditLogAdapter(new JsonAuditLogAdapter(), jdbc, Clock.systemUTC());
        writer.logEvent(actor("audit-a", "alice"), "chat.blocked", Map.of("reason", "injection", "score", 7));
        writer.logEvent(actor("audit-a", "alice"), "chat.completed", Map.of("sessionId", "s1"));
        writer.logEvent(actor("audit-b", "bob"), "chat.blocked", Map.of("reason", "jailbreak"));
        assertEquals(0, writer.lost());

        AuditQueryPort afterRestart = new JdbcAuditLogAdapter(new JsonAuditLogAdapter(), jdbc, Clock.systemUTC());
        List<AuditQueryPort.AuditRecord> ofA = afterRestart.recent(new AuditQueryPort.Query("audit-a", null, null, 50));
        assertEquals(2, ofA.size());
        assertEquals("chat.completed", ofA.get(0).eventType(), "Newest first.");
        assertTrue(ofA.stream().allMatch(r -> r.tenantId().equals("audit-a")));
        assertEquals(Set.of("USER"), ofA.get(1).roles());
        assertEquals("injection", ofA.get(1).data().get("reason"));
        assertEquals(7, ofA.get(1).data().get("score"));

        assertEquals(1, afterRestart.recent(new AuditQueryPort.Query("audit-a", "chat.blocked", null, 50)).size());
        assertEquals(1, afterRestart.recent(new AuditQueryPort.Query("audit-a", null, null, 1)).size());
        assertTrue(afterRestart.recent(new AuditQueryPort.Query("audit-a", null, Instant.now().plusSeconds(60), 50)).isEmpty());
    }

    @Test
    void old_audit_events_and_past_counters_are_purged() {
        Instant now = Instant.parse("2026-06-01T00:00:00Z");
        new JdbcAuditLogAdapter(new JsonAuditLogAdapter(), jdbc, Clock.fixed(now.minus(Duration.ofDays(100)), ZoneOffset.UTC))
                .logEvent(actor("audit-old", "alice"), "chat.completed", Map.of());
        new JdbcAuditLogAdapter(new JsonAuditLogAdapter(), jdbc, Clock.fixed(now.minus(Duration.ofDays(10)), ZoneOffset.UTC))
                .logEvent(actor("audit-old", "alice"), "chat.blocked", Map.of());
        long minute = now.toEpochMilli() / 60_000L;
        TenantUsagePort usage = new JdbcTenantUsage(jdbc);
        usage.tryConsume("purge-tenant", minute - 60, 1, 10, 100);
        usage.tryConsume("purge-tenant", minute, 1, 10, 100);

        RuntimeStateSchema schema = new RuntimeStateSchema(jdbc);
        assertTrue(schema.purge(now, Duration.ofDays(90)) >= 2);

        AuditQueryPort audit = new JdbcAuditLogAdapter(new JsonAuditLogAdapter(), jdbc, Clock.systemUTC());
        List<AuditQueryPort.AuditRecord> kept = audit.recent(new AuditQueryPort.Query("audit-old", null, null, 50));
        assertEquals(1, kept.size());
        assertEquals("chat.blocked", kept.get(0).eventType());
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM gs_quota_window WHERE tenant_id = 'purge-tenant'", Integer.class));

        // Zero keeps every audit event.
        schema.purge(now.plus(Duration.ofDays(3650)), Duration.ZERO);
        assertEquals(1, audit.recent(new AuditQueryPort.Query("audit-old", null, null, 50)).size());
    }

    @Test
    void a_quarantine_outlives_a_restart() {
        Clock clock = Clock.fixed(Instant.parse("2026-03-01T10:00:00Z"), ZoneOffset.UTC);
        ThreatMonitor.Assessment hit = monitor(clock).record("user:restart-attacker", ThreatSignal.HONEYTOKEN_USED);
        assertEquals(ThreatMonitor.Level.QUARANTINE, hit.level());

        ThreatMonitor afterRestart = monitor(clock);
        ThreatMonitor.Assessment seen = afterRestart.assess("user:restart-attacker");
        assertEquals(ThreatMonitor.Level.QUARANTINE, seen.level());
        assertEquals(hit.quarantinedUntil(), seen.quarantinedUntil());
        assertEquals(1, seen.signals().get(ThreatSignal.HONEYTOKEN_USED));
        assertTrue(afterRestart.suspects().stream().anyMatch(a -> a.caller().equals("user:restart-attacker")));

        assertTrue(afterRestart.release("user:restart-attacker"));
        assertEquals(ThreatMonitor.Level.NORMAL, monitor(clock).assess("user:restart-attacker").level());
    }

    @Test
    void a_caller_spread_over_two_instances_adds_up_to_one_score() {
        Clock clock = Clock.fixed(Instant.parse("2026-03-01T10:00:00Z"), ZoneOffset.UTC);
        ThreatMonitor one = monitor(clock);
        ThreatMonitor two = monitor(clock);
        // Two refusals on each instance: 30 on each alone, under the quarantine score of 50.
        one.record("user:spread", ThreatSignal.BLOCKED_PROMPT);
        two.record("user:spread", ThreatSignal.BLOCKED_PROMPT);
        one.record("user:spread", ThreatSignal.BLOCKED_PROMPT);
        ThreatMonitor.Assessment fourth = two.record("user:spread", ThreatSignal.BLOCKED_PROMPT);

        assertEquals(60, fourth.score());
        assertEquals(ThreatMonitor.Level.QUARANTINE, fourth.level());
        assertEquals(ThreatMonitor.Level.QUARANTINE, one.assess("user:spread").level());
        assertEquals(4, one.assess("user:spread").signals().get(ThreatSignal.BLOCKED_PROMPT));
    }

    @Test
    void signals_recorded_at_the_same_time_are_all_counted() throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-03-01T10:00:00Z"), ZoneOffset.UTC);
        ThreatMonitor one = monitor(clock);
        ThreatMonitor two = monitor(clock);
        List<Callable<ThreatMonitor.Assessment>> calls = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            ThreatMonitor m = i % 2 == 0 ? one : two;
            // Weight zero: the count is what is checked, without a quarantine in the way.
            calls.add(() -> m.record("user:burst", ThreatSignal.UNGROUNDED_ANSWER));
        }
        together(calls);
        assertEquals(20, monitor(clock).assess("user:burst").signals().get(ThreatSignal.UNGROUNDED_ANSWER));
    }

    @Test
    void the_quota_is_one_budget_for_every_instance() throws Exception {
        TenantUsagePort one = new JdbcTenantUsage(jdbc);
        TenantUsagePort two = new JdbcTenantUsage(jdbc);
        List<Callable<TenantUsagePort.Outcome>> calls = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            TenantUsagePort port = i % 2 == 0 ? one : two;
            calls.add(() -> port.tryConsume("quota-shared", 1000, 10, 12, 1_000_000));
        }
        List<TenantUsagePort.Outcome> outcomes = together(calls);
        assertEquals(12, outcomes.stream().filter(o -> o == TenantUsagePort.Outcome.OK).count());
        assertEquals(18, outcomes.stream().filter(o -> o == TenantUsagePort.Outcome.RATE_EXCEEDED).count());

        // A new minute is a new budget.
        assertEquals(TenantUsagePort.Outcome.OK, one.tryConsume("quota-shared", 1001, 10, 12, 1_000_000));
    }

    @Test
    void the_token_budget_is_refused_before_it_is_passed() {
        TenantUsagePort usage = new JdbcTenantUsage(jdbc);
        assertEquals(TenantUsagePort.Outcome.OK, usage.tryConsume("quota-tokens", 7, 60, 100, 100));
        assertEquals(TenantUsagePort.Outcome.BUDGET_EXCEEDED, usage.tryConsume("quota-tokens", 7, 50, 100, 100));
        assertEquals(TenantUsagePort.Outcome.OK, usage.tryConsume("quota-tokens", 7, 40, 100, 100));
        // A first request that is alone over the budget, and a tenant cut off with a quota of zero.
        assertEquals(TenantUsagePort.Outcome.BUDGET_EXCEEDED, usage.tryConsume("quota-big", 7, 101, 100, 100));
        assertEquals(TenantUsagePort.Outcome.RATE_EXCEEDED, usage.tryConsume("quota-off", 7, 1, 0, 100));
        assertEquals(0, jdbc.queryForObject(
                "SELECT count(*) FROM gs_quota_window WHERE tenant_id IN ('quota-big', 'quota-off')", Integer.class));
    }

    /** Runs the calls at the same time, on as many threads, and returns their results in order. */
    private static <T> List<T> together(List<Callable<T>> calls) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(calls.size());
        try {
            List<T> results = new ArrayList<>();
            for (Future<T> f : pool.invokeAll(calls)) results.add(f.get());
            return results;
        } finally {
            pool.shutdownNow();
        }
    }
}
