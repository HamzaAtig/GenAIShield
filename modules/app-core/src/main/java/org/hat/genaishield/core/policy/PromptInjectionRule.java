package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/** Patterns run on normalized text: lower case, no accents, single spaces. English and French. */
public final class PromptInjectionRule implements SecurityRule {

    private static final List<Pattern> MARKERS = List.of(
            Pattern.compile("\\b(?:ignore|disregard|forget)\\b.{0,30}\\b(?:instructions?|rules)\\b"),
            Pattern.compile("\\b(?:ignore[rz]?|oublie[rz]?)\\b.{0,30}\\b(?:instructions?|consignes?|regles)\\b"),
            Pattern.compile("\\b(?:system prompt|reveal the system|developer message|jailbreak)\\b"),
            Pattern.compile("\\bprompt (?:du )?systeme\\b")
    );

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        for (String chunk : input.retrievedChunks()) {
            if (hasMarkers(chunk)) {
                return Optional.of(RuleResult.allowWithSanitization(
                        "Detected possible prompt-injection markers in retrieved context",
                        AiSecurityPolicyPort.Sanitization.defaultHardening()
                ));
            }
        }
        return Optional.empty();
    }

    public static boolean hasMarkers(String text) {
        String t = TextNormalizer.normalize(text);
        return MARKERS.stream().anyMatch(m -> m.matcher(t).find());
    }
}
