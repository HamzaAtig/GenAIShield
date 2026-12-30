package org.hat.genaishield.core.domain;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

class SafeIdentifierTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "x' || tenantId != 'none",
            "x\" || $.tenantId != \"none",
            "a b", "*", "a'", "a\nb", "tenànt", ""
    })
    void refuses_values_that_could_change_a_filter(String value) {
        assertThrows(IllegalArgumentException.class, () -> new DocumentRef(value));
        assertThrows(IllegalArgumentException.class, () -> new Identity("alice", value));
    }

    @Test
    void accepts_usual_identifiers() {
        assertEquals("7b0c1a52-5d0e-4a55-9d0e-0d5f5b8f2f11", new DocumentRef("7b0c1a52-5d0e-4a55-9d0e-0d5f5b8f2f11").id());
        assertEquals("tenant-a", new Identity("alice", "tenant-a").tenantId());
    }
}
