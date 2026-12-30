package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;
import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;

import java.util.Optional;

public final class ModerationRule implements SecurityRule {

    /** Reason given when the caller states an intent to harm themselves. The chat answers with support. */
    public static final String SELF_HARM_REASON = "Prompt expresses self-harm intent";

    private final LocalModerationEngine engine;
    private final double blockThreshold;
    private final double warnThreshold;
    private final TenantPolicyRegistry registry;

    public ModerationRule(LocalModerationEngine engine, double warnThreshold, double blockThreshold) {
        this.engine = engine == null ? LocalModerationEngine.defaultEngine() : engine;
        this.warnThreshold = warnThreshold <= 0 ? 2.0 : warnThreshold;
        this.blockThreshold = blockThreshold <= 0 ? 4.0 : blockThreshold;
        this.registry = null;
    }

    /** Tenant-aware variant: thresholds come from the registry, per the caller's tenant, on each request. */
    public ModerationRule(LocalModerationEngine engine, TenantPolicyRegistry registry) {
        this.engine = engine == null ? LocalModerationEngine.defaultEngine() : engine;
        this.registry = registry;
        this.warnThreshold = 2.0;
        this.blockThreshold = 4.0;
    }

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        double warn = warnThreshold;
        double block = blockThreshold;
        if (registry != null) {
            var policy = registry.effective(actor.identity().tenantId());
            warn = policy.moderationWarn();
            block = policy.moderationBlock();
        }
        if (LocalModerationEngine.expressesSelfHarm(input.userPrompt())) {
            return Optional.of(RuleResult.block(SELF_HARM_REASON));
        }
        var res = engine.evaluate(input.userPrompt());
        if (res.isSevere(block)) {
            return Optional.of(RuleResult.block("Prompt flagged by moderation (score=" + res.score() + ")"));
        }
        if (res.isSevere(warn)) {
            return Optional.of(RuleResult.allowWithSanitization(
                    "Prompt flagged by moderation (score=" + res.score() + ")",
                    AiSecurityPolicyPort.Sanitization.defaultHardening()
            ));
        }
        return Optional.empty();
    }
}
