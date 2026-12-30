package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;
import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;

import java.util.List;

public final class DefaultAiSecurityPolicy implements AiSecurityPolicyPort {

    private final CompositeAiSecurityPolicy delegate;

    public DefaultAiSecurityPolicy() {
        this(new ModerationRule(LocalModerationEngine.defaultEngine(), 2.0, 4.0));
    }

    public DefaultAiSecurityPolicy(double warnThreshold, double blockThreshold) {
        this(new ModerationRule(LocalModerationEngine.defaultEngine(), warnThreshold, blockThreshold));
    }

    /** Moderation thresholds come per-tenant from the registry, on each request. */
    public DefaultAiSecurityPolicy(TenantPolicyRegistry registry) {
        this(new ModerationRule(LocalModerationEngine.defaultEngine(), registry));
    }

    private DefaultAiSecurityPolicy(ModerationRule moderationRule) {
        this.delegate = new CompositeAiSecurityPolicy(List.of(
                new ContextStuffingRule(),
                new ExfiltrationRule(),
                new JailbreakRule(),
                new EncodedPayloadRule(),
                new UrlExfiltrationRule(),
                moderationRule,
                new PromptInjectionRule(),
                new DefaultSanitizationRule()
        ));
    }

    @Override
    public Decision evaluate(org.hat.genaishield.core.domain.ActorContext actor, PolicyInput input) {
        return delegate.evaluate(actor, input);
    }
}
