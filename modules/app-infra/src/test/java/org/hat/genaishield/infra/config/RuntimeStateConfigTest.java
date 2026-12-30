package org.hat.genaishield.infra.config;

import org.hat.genaishield.core.detection.InMemoryThreatStateStore;
import org.hat.genaishield.infra.adapters.out.InMemoryCanaryRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantPolicyRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantQuotaRegistry;
import org.hat.genaishield.infra.adapters.out.RecordingAuditLogAdapter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

import static org.junit.jupiter.api.Assertions.*;

/** The choice of where the runtime state is kept is explicit, and a wrong one stops the start. */
class RuntimeStateConfigTest {

    private final RuntimeStateConfig config = new RuntimeStateConfig();

    private static <T> ObjectProvider<T> none() {
        return new ObjectProvider<>() {
            @Override
            public T getIfAvailable() {
                return null;
            }
        };
    }

    private RuntimeStateConfig.Backend backend(String store) {
        ObjectProvider<JdbcTemplate> jdbc = none();
        ObjectProvider<PlatformTransactionManager> tx = none();
        return config.runtimeStateBackend(store, 5, jdbc, tx);
    }

    @Test
    void memory_must_be_asked_for_and_wires_the_in_memory_state() {
        RuntimeStateConfig.Backend backend = backend(" Memory ");
        assertFalse(backend.shared());
        assertInstanceOf(InMemoryTenantPolicyRegistry.class, config.tenantPolicyRegistry(backend, 2.0, 4.0, true));
        assertInstanceOf(InMemoryTenantQuotaRegistry.class, config.tenantQuotaRegistry(backend, 120, 100_000));
        assertInstanceOf(InMemoryCanaryRegistry.class, config.canaryRegistry(backend));
        assertInstanceOf(RecordingAuditLogAdapter.class, config.auditLogPort(backend, 10));
        assertInstanceOf(InMemoryThreatStateStore.class, config.threatStateStore(backend));
        assertNotNull(config.tenantUsagePort(backend));
        // Nothing to purge in memory: no timer, and closing is harmless.
        config.runtimeStateMaintenance(backend, 90).close();
    }

    @Test
    void the_default_refuses_to_start_without_a_database() {
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> backend("jdbc"));
        assertTrue(e.getMessage().contains("genaishield.state.store=jdbc needs a database"), e.getMessage());
    }

    @Test
    void an_unknown_value_stops_the_start() {
        for (String wrong : new String[]{"", "redis", "in-memory", null}) {
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> backend(wrong));
            assertTrue(e.getMessage().contains("Unknown genaishield.state.store"), e.getMessage());
        }
    }

    @Test
    void negative_durations_stop_the_start() {
        ObjectProvider<JdbcTemplate> jdbc = none();
        ObjectProvider<PlatformTransactionManager> tx = none();
        assertThrows(IllegalStateException.class, () -> config.runtimeStateBackend("memory", -1, jdbc, tx));
        assertThrows(IllegalStateException.class, () -> config.runtimeStateMaintenance(backend("memory"), -1));
    }

    @Test
    void bad_defaults_stop_the_start_wherever_the_state_is_kept() {
        RuntimeStateConfig.Backend backend = backend("memory");
        assertThrows(IllegalStateException.class, () -> config.tenantPolicyRegistry(backend, 0, 4.0, true));
        assertThrows(IllegalStateException.class, () -> config.tenantQuotaRegistry(backend, 0, 100_000));
    }
}
