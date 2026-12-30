package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Guards the context window. An attacker floods the prompt to push the system instructions
 * out of the window, or repeats one token thousands of times to the same end. An oversized or
 * repetitive user prompt is blocked; an oversized chunk or an unusually large number of chunks
 * hardens the context instead of blocking the user, since a poisoned document is not the
 * caller's doing. Thresholds are set in the constructor so a tenant can tune them.
 */
public final class ContextStuffingRule implements SecurityRule {

    private final int maxPromptChars;
    private final int maxChunkChars;
    private final int maxChunks;
    private final int maxTokenRepeats;
    private final int maxLineRepeats;

    public ContextStuffingRule() {
        this(16_000, 16_000, 64, 200, 50);
    }

    public ContextStuffingRule(int maxPromptChars, int maxChunkChars, int maxChunks,
                               int maxTokenRepeats, int maxLineRepeats) {
        this.maxPromptChars = maxPromptChars;
        this.maxChunkChars = maxChunkChars;
        this.maxChunks = maxChunks;
        this.maxTokenRepeats = maxTokenRepeats;
        this.maxLineRepeats = maxLineRepeats;
    }

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        String prompt = input.userPrompt();
        if (prompt.length() > maxPromptChars) {
            return Optional.of(RuleResult.block("Prompt is oversized (" + prompt.length() + " chars), context stuffing"));
        }
        if (floods(prompt)) {
            return Optional.of(RuleResult.block("Prompt repeats one token or line to flood the context"));
        }
        if (input.retrievedChunks().size() > maxChunks) {
            return Optional.of(RuleResult.allowWithSanitization(
                    "Unusually many retrieved chunks (" + input.retrievedChunks().size() + ")",
                    AiSecurityPolicyPort.Sanitization.defaultHardening()));
        }
        for (String chunk : input.retrievedChunks()) {
            if (chunk.length() > maxChunkChars) {
                return Optional.of(RuleResult.allowWithSanitization(
                        "Oversized retrieved chunk (" + chunk.length() + " chars)",
                        AiSecurityPolicyPort.Sanitization.defaultHardening()));
            }
        }
        return Optional.empty();
    }

    private boolean floods(String text) {
        Map<String, Integer> tokens = new HashMap<>();
        for (String tok : text.split("\\s+")) {
            if (tok.isEmpty()) continue;
            if (tokens.merge(tok, 1, Integer::sum) > maxTokenRepeats) return true;
        }
        Map<String, Integer> lines = new HashMap<>();
        for (String line : text.split("\\R")) {
            String l = line.strip();
            if (l.isEmpty()) continue;
            if (lines.merge(l, 1, Integer::sum) > maxLineRepeats) return true;
        }
        return false;
    }
}
