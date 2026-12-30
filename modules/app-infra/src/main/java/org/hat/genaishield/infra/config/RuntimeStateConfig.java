package org.hat.genaishield.infra.config;

import org.hat.genaishield.core.detection.InMemoryThreatStateStore;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatStateStore;
import org.hat.genaishield.core.ports.out.CanaryRegistry;
import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.hat.genaishield.core.ports.out.TenantUsagePort;
import org.hat.genaishield.infra.adapters.out.AuditStore;
import org.hat.genaishield.infra.adapters.out.InMemoryCanaryRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantPolicyRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantQuotaRegistry;
import org.hat.genaishield.infra.adapters.out.JsonAuditLogAdapter;
import org.hat.genaishield.infra.adapters.out.RecordingAuditLogAdapter;
import org.hat.genaishield.infra.adapters.out.state.FallbackTenantUsage;
import org.hat.genaishield.infra.adapters.out.state.FallbackThreatStateStore;
import org.hat.genaishield.infra.adapters.out.state.JdbcAuditLogAdapter;
import org.hat.genaishield.infra.adapters.out.state.JdbcCanaryRegistry;
import org.hat.genaishield.infra.adapters.out.state.JdbcTenantPolicyRegistry;
import org.hat.genaishield.infra.adapters.out.state.JdbcTenantQuotaRegistry;
import org.hat.genaishield.infra.adapters.out.state.JdbcTenantUsage;
import org.hat.genaishield.infra.adapters.out.state.JdbcThreatStateStore;
import org.hat.genaishield.infra.adapters.out.state.RuntimeStateSchema;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Where the service keeps what it decides and learns while it runs: tenant overrides, canaries,
 * audit events, threat scores and quota counters.
 *
 * <p>genaishield.state.store chooses. "jdbc", the default, keeps it in the database: it outlives
 * a restart and it is one state for every instance. "memory" keeps it in the instance: lost at
 * restart, different on each instance, for a development machine with no database only. Any other
 * value stops the start, and so does "jdbc" without a database.
 */
@Configuration
public class RuntimeStateConfig {

    private static final Logger LOG = LoggerFactory.getLogger(RuntimeStateConfig.class);

    /** The database of the runtime state, or nothing when it is kept in memory. */
    public record Backend(JdbcTemplate jdbc, TransactionTemplate tx, Duration keepFor) {
        public boolean shared() {
            return jdbc != null;
        }
    }

    /** Removes expired rows once an hour, and once at start. Does nothing in memory mode. */
    public static final class Maintenance implements AutoCloseable {
        private final ScheduledExecutorService timer;

        Maintenance(Backend backend, Duration auditRetention) {
            if (!backend.shared()) {
                this.timer = null;
                return;
            }
            RuntimeStateSchema schema = new RuntimeStateSchema(backend.jdbc());
            this.timer = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "runtime-state-maintenance");
                t.setDaemon(true);
                return t;
            });
            this.timer.scheduleWithFixedDelay(() -> {
                try {
                    int removed = schema.purge(Clock.systemUTC().instant(), auditRetention);
                    if (removed > 0) LOG.info("Runtime state: {} expired rows removed", removed);
                } catch (RuntimeException e) {
                    LOG.warn("Runtime state: maintenance failed, it will run again: {}", e.getMessage());
                }
            }, 0, 1, TimeUnit.HOURS);
        }

        @Override
        public void close() {
            if (timer != null) timer.shutdownNow();
        }
    }

    @Bean
    Backend runtimeStateBackend(@Value("${genaishield.state.store:jdbc}") String store,
                                @Value("${genaishield.state.cache-seconds:5}") long cacheSeconds,
                                ObjectProvider<JdbcTemplate> jdbc,
                                ObjectProvider<PlatformTransactionManager> transactions) {
        String mode = store == null ? "" : store.trim().toLowerCase(Locale.ROOT);
        if (cacheSeconds < 0) {
            throw new IllegalStateException("genaishield.state.cache-seconds cannot be negative, got " + cacheSeconds);
        }
        if (mode.equals("memory")) {
            LOG.warn("Runtime state: kept in memory. Tenant overrides, audit events, threat scores, canaries and quota "
                    + "counters are lost at restart and differ between instances. Set genaishield.state.store=jdbc.");
            return new Backend(null, null, Duration.ZERO);
        }
        if (!mode.equals("jdbc")) {
            throw new IllegalStateException("Unknown genaishield.state.store '" + store + "'. Use jdbc or memory.");
        }
        JdbcTemplate template = jdbc.getIfAvailable();
        PlatformTransactionManager manager = transactions.getIfAvailable();
        if (template == null || manager == null) {
            throw new IllegalStateException("genaishield.state.store=jdbc needs a database. "
                    + "Configure the datasource, or set genaishield.state.store=memory on a development machine.");
        }
        new RuntimeStateSchema(template).install();
        LOG.info("Runtime state: kept in the database, shared by every instance (settings reused for {} s)", cacheSeconds);
        return new Backend(template, new TransactionTemplate(manager), Duration.ofSeconds(cacheSeconds));
    }

    @Bean(destroyMethod = "close")
    Maintenance runtimeStateMaintenance(Backend backend,
                                        @Value("${genaishield.audit.retention-days:90}") long retentionDays) {
        if (retentionDays < 0) {
            throw new IllegalStateException("genaishield.audit.retention-days cannot be negative, got " + retentionDays);
        }
        // Zero keeps every audit event.
        return new Maintenance(backend, Duration.ofDays(retentionDays));
    }

    @Bean
    TenantPolicyRegistry tenantPolicyRegistry(Backend backend,
                                              @Value("${genaishield.policy.moderation-warn:2.0}") double moderationWarn,
                                              @Value("${genaishield.policy.moderation-block:4.0}") double moderationBlock,
                                              @Value("${genaishield.ingest.reject-poisoned:true}") boolean rejectPoisoned) {
        if (!backend.shared()) {
            return new InMemoryTenantPolicyRegistry(moderationWarn, moderationBlock, rejectPoisoned);
        }
        return new JdbcTenantPolicyRegistry(
                InMemoryTenantPolicyRegistry.checkedDefaults(moderationWarn, moderationBlock, rejectPoisoned),
                backend.jdbc(), backend.tx(), backend.keepFor(), Clock.systemUTC());
    }

    @Bean
    TenantQuotaRegistry tenantQuotaRegistry(Backend backend,
                                            @Value("${genaishield.quota.requests-per-minute:120}") int requestsPerMinute,
                                            @Value("${genaishield.quota.tokens-per-minute:100000}") long tokensPerMinute) {
        if (!backend.shared()) {
            return new InMemoryTenantQuotaRegistry(requestsPerMinute, tokensPerMinute);
        }
        return new JdbcTenantQuotaRegistry(
                InMemoryTenantQuotaRegistry.checkedDefaults(requestsPerMinute, tokensPerMinute),
                backend.jdbc(), backend.tx(), backend.keepFor(), Clock.systemUTC());
    }

    @Bean
    CanaryRegistry canaryRegistry(Backend backend) {
        return backend.shared()
                ? new JdbcCanaryRegistry(backend.jdbc(), backend.keepFor(), Clock.systemUTC())
                : new InMemoryCanaryRegistry();
    }

    /** One instance serves both the write port (AuditLogPort) and the read port (AuditQueryPort). */
    @Bean
    AuditStore auditLogPort(Backend backend, @Value("${genaishield.audit.buffer-size:1000}") int bufferSize) {
        return backend.shared()
                ? new JdbcAuditLogAdapter(new JsonAuditLogAdapter(), backend.jdbc(), Clock.systemUTC())
                : new RecordingAuditLogAdapter(bufferSize, Clock.systemUTC());
    }

    @Bean
    ThreatStateStore threatStateStore(Backend backend) {
        int maxCallers = ThreatMonitor.Settings.defaults().maxCallers();
        return backend.shared()
                ? new FallbackThreatStateStore(new JdbcThreatStateStore(backend.jdbc(), backend.tx()), maxCallers)
                : new InMemoryThreatStateStore(maxCallers);
    }

    @Bean
    TenantUsagePort tenantUsagePort(Backend backend) {
        return backend.shared()
                ? new FallbackTenantUsage(new JdbcTenantUsage(backend.jdbc()), 10_000)
                : TenantUsagePort.inMemory(10_000);
    }
}
