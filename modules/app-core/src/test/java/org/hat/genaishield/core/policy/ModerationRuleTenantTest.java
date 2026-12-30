package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort.Decision.Outcome;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort.PolicyInput;
import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

class ModerationRuleTenantTest {

    // Deterministic engine: the word "spam" scores 3.0.
    private static LocalModerationEngine engine() {
        return new LocalModerationEngine(List.of(
                new LocalModerationEngine.Rule("test", 3.0, Pattern.compile("spam"))));
    }

    // "strict" blocks at 2.0, every other tenant blocks at 100.0.
    private static TenantPolicyRegistry registry() {
        return new TenantPolicyRegistry() {
            public TenantPolicy defaults() {
                return new TenantPolicy(1.0, 100.0, false);
            }

            public TenantPolicy effective(String tenantId) {
                return "strict".equals(tenantId) ? new TenantPolicy(1.0, 2.0, false) : defaults();
            }

            public TenantPolicy update(String tenantId, Patch patch) {
                return effective(tenantId);
            }

            public Map<String, TenantPolicy> overrides() {
                return Map.of();
            }
        };
    }

    private static ActorContext actor(String tenantId) {
        return new ActorContext(new Identity("u1", tenantId), Set.of("USER"));
    }

    @Test
    void a_strict_tenant_blocks_what_a_lenient_tenant_only_sanitizes() {
        var rule = new ModerationRule(engine(), registry());
        var input = new PolicyInput("this is spam", List.of(), null);

        var strict = rule.evaluate(actor("strict"), input);
        assertTrue(strict.isPresent());
        assertEquals(Outcome.BLOCK, strict.get().outcome());

        var lenient = rule.evaluate(actor("lenient"), input);
        assertTrue(lenient.isPresent());
        assertEquals(Outcome.ALLOW_WITH_SANITIZATION, lenient.get().outcome());
    }

    @Test
    void a_fixed_threshold_rule_ignores_the_tenant() {
        var rule = new ModerationRule(engine(), 1.0, 2.0);
        var input = new PolicyInput("this is spam", List.of(), null);
        assertEquals(Outcome.BLOCK, rule.evaluate(actor("lenient"), input).get().outcome());
        assertEquals(Outcome.BLOCK, rule.evaluate(actor("strict"), input).get().outcome());
    }
}
