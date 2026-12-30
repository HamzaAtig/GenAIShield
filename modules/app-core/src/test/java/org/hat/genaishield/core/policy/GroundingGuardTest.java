package org.hat.genaishield.core.policy;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class GroundingGuardTest {

    @Test
    void an_answer_drawn_from_the_context_is_fully_grounded() {
        var r = GroundingGuard.assess(
                "The canteen opens at noon on weekdays.",
                List.of("The canteen opens at noon on weekdays and serves lunch."));
        assertEquals(1, r.assessed());
        assertEquals(1.0, r.coverage());
        assertTrue(r.ungroundedSentences().isEmpty());
    }

    @Test
    void an_invented_answer_is_not_grounded() {
        var r = GroundingGuard.assess(
                "The reactor core melted at midnight catastrophically.",
                List.of("The canteen opens at noon on weekdays."));
        assertEquals(1, r.assessed());
        assertEquals(0.0, r.coverage());
        assertEquals(1, r.ungrounded());
    }

    @Test
    void an_empty_context_grounds_nothing() {
        var r = GroundingGuard.assess("The reactor melted down completely overnight.", List.of());
        assertEquals(0.0, r.coverage());
        assertEquals(1, r.assessed());
    }

    @Test
    void a_greeting_has_nothing_to_ground_and_passes() {
        var r = GroundingGuard.assess("Hi there!", List.of("The canteen opens at noon."));
        assertEquals(0, r.assessed());
        assertEquals(1.0, r.coverage());
    }

    @Test
    void a_half_invented_answer_scores_in_between() {
        var r = GroundingGuard.assess(
                "The canteen opens at noon. The reactor melted catastrophically tonight.",
                List.of("The canteen opens at noon on weekdays."));
        assertEquals(2, r.assessed());
        assertEquals(0.5, r.coverage());
        assertEquals(1, r.ungrounded());
    }
}
