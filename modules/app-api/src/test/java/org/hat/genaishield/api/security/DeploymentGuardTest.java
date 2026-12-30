package org.hat.genaishield.api.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DeploymentGuardTest {

    private static final String DEV_ISSUER = "http://localhost:8081/realms/genaishield";

    @Test
    void development_settings_are_fine_on_a_loopback_address() {
        assertTrue(DeploymentGuard.problems("127.0.0.1", DEV_ISSUER, "genaishield", false).isEmpty());
        assertTrue(DeploymentGuard.problems("localhost", DEV_ISSUER, "genaishield", false).isEmpty());
        assertDoesNotThrow(() -> new DeploymentGuard("127.0.0.1", DEV_ISSUER, "genaishield", false));
    }

    @Test
    void an_exposed_address_refuses_the_development_settings() {
        assertEquals(2, DeploymentGuard.problems("0.0.0.0", DEV_ISSUER, "genaishield", false).size());
        assertEquals(2, DeploymentGuard.problems("", DEV_ISSUER, "", false).size());
        assertThrows(IllegalStateException.class,
                () -> new DeploymentGuard("10.0.0.5", DEV_ISSUER, "genaishield", false));
    }

    @Test
    void an_exposed_address_starts_with_https_and_its_own_password() {
        assertTrue(DeploymentGuard.problems("0.0.0.0", "https://id.example.com/realms/x", "Zx9-long-secret", false).isEmpty());
    }

    @Test
    void the_issuer_override_never_excuses_the_default_password() {
        assertTrue(DeploymentGuard.problems("10.77.0.1", "http://10.77.0.1:18081/realms/x", "lab-secret", true).isEmpty());
        assertEquals(1, DeploymentGuard.problems("10.77.0.1", "http://10.77.0.1:18081/realms/x", "genaishield", true).size());
    }
}
