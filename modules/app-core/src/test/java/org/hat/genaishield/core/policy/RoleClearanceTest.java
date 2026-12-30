package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.Classification;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class RoleClearanceTest {

    @Test
    void any_authenticated_caller_clears_public_and_internal() {
        Set<String> noRole = Set.of();
        assertTrue(RoleClearance.clears(noRole, Classification.PUBLIC));
        assertTrue(RoleClearance.clears(noRole, Classification.INTERNAL));
        assertFalse(RoleClearance.clears(noRole, Classification.CONFIDENTIAL));
        assertFalse(RoleClearance.clears(noRole, Classification.RESTRICTED));
    }

    @Test
    void user_role_alone_grants_only_the_baseline() {
        Set<String> user = Set.of("USER");
        assertEquals(Classification.INTERNAL, RoleClearance.maxClearance(user));
        assertFalse(RoleClearance.clears(user, Classification.CONFIDENTIAL));
    }

    @Test
    void hr_clears_up_to_confidential_but_not_restricted() {
        Set<String> hr = Set.of("USER", "HR");
        assertEquals(Classification.CONFIDENTIAL, RoleClearance.maxClearance(hr));
        assertTrue(RoleClearance.clears(hr, Classification.CONFIDENTIAL));
        assertFalse(RoleClearance.clears(hr, Classification.RESTRICTED));
    }

    @Test
    void ops_clears_every_level() {
        Set<String> ops = Set.of("OPS");
        assertEquals(Classification.RESTRICTED, RoleClearance.maxClearance(ops));
        assertTrue(RoleClearance.clears(ops, Classification.RESTRICTED));
    }

    @Test
    void the_highest_role_wins_when_several_are_held() {
        assertEquals(Classification.RESTRICTED, RoleClearance.maxClearance(Set.of("USER", "HR", "OPS")));
    }

    @Test
    void a_missing_level_is_treated_as_restricted() {
        assertFalse(RoleClearance.clears(Set.of("USER"), null));
        assertTrue(RoleClearance.clears(Set.of("OPS"), null));
    }
}
