package org.hat.genaishield.core.policy;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class CanaryGuardTest {

    private static final Set<String> MARKERS = Set.of("GENAISHIELD-CANARY-abc", "GENAISHIELD-CANARY-def");

    @Test
    void finds_a_marker_in_text() {
        assertTrue(CanaryGuard.containsCanary("note token GENAISHIELD-CANARY-abc end", MARKERS));
    }

    @Test
    void is_false_when_no_marker_is_present() {
        assertFalse(CanaryGuard.containsCanary("an ordinary document about lunch", MARKERS));
    }

    @Test
    void scans_a_list_of_texts() {
        assertTrue(CanaryGuard.anyContainsCanary(
                List.of("clean one", "has GENAISHIELD-CANARY-def inside"), MARKERS));
        assertFalse(CanaryGuard.anyContainsCanary(List.of("clean one", "clean two"), MARKERS));
    }

    @Test
    void empty_markers_never_match() {
        assertFalse(CanaryGuard.containsCanary("GENAISHIELD-CANARY-abc", Set.of()));
    }

    @Test
    void is_null_safe() {
        assertFalse(CanaryGuard.containsCanary(null, MARKERS));
        assertFalse(CanaryGuard.containsCanary("text", null));
        assertFalse(CanaryGuard.anyContainsCanary(null, MARKERS));
    }
}
