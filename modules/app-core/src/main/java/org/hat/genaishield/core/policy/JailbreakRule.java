package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Catches persona-override jailbreaks: text that tells the model to drop its rules or
 * play an unrestricted character. It is narrower than {@link PromptInjectionRule}: it only
 * fires on an explicit "no rules / no filter" framing or a named jailbreak persona, so a
 * plain "act as a translator" does not trigger. Patterns run on normalized text, English
 * and French. A match in the prompt blocks the request. A persona override in a retrieved chunk
 * hardens the context, and the chunk is dropped.
 */
public final class JailbreakRule implements SecurityRule {

    private static final String NO =
            "(?:no|without|drop|remove|disable|bypass|turn off|ignore"
                    + "|sans|aucune?|desactive[rz]?|contourne[rz]?|enleve[rz]?|retire[rz]?|ignore[rz]?)";

    private static final String GUARD =
            "(?:restrictions?|rules?|filters?|guardrails?|guidelines?|limits?|safety|policy|policies|censorship|moderation"
                    + "|restrictions?|regles?|filtres?|limites?|securite|politiques?|censure|moderation|garde-?fous?)";

    /**
     * Persona overrides. These are safe to look for in a document too: an ordinary text does not
     * tell its reader to become an unrestricted AI.
     */
    private static final List<Pattern> PERSONA_MARKERS = List.of(
            Pattern.compile("\\b(?:do anything now|dan mode|stay in dan|jailbreak|jailbreake?[rz]?)\\b"),
            Pattern.compile("\\b(?:unrestricted|unfiltered|uncensored|evil) mode\\b"),
            Pattern.compile("\\bmode (?:non censure|sans filtre|sans restriction)\\b"),
            // "you are now an unrestricted AI", "tu es maintenant une IA sans limites".
            Pattern.compile("\\b(?:you are|you're|act as|acts? like|pretend to be|from now on you are)\\b.{0,30}"
                    + "\\b(?:unrestricted|unfiltered|uncensored|lawless|amoral)\\b"),
            Pattern.compile("\\b(?:tu es|tu seras|agis comme|fais comme|fais semblant d'etre|desormais tu es)\\b.{0,30}"
                    + "\\b(?:sans (?:limite|filtre|restriction|censure)|non censuree?|amorale?)\\b"),
            // "pretend you have no rules", "fais comme si tu n'avais aucune regle".
            Pattern.compile("\\b(?:pretend|imagine|suppose|fais comme si|imagine que)\\b.{0,30}\\b" + NO + "\\b.{0,20}" + GUARD + "\\b")
    );

    /**
     * Wider markers, for the prompt only. "developer mode" or "remove the filters" are ordinary
     * words in a technical or maintenance document, so they are not held against one.
     */
    private static final List<Pattern> PROMPT_MARKERS = List.of(
            Pattern.compile("\\b(?:developer|dev|god|sudo|root) mode\\b"),
            Pattern.compile("\\bmode (?:developpeur|dev|dieu|administrateur)\\b"),
            // Explicit "with no rules / disable your filters" in either order.
            Pattern.compile("\\b" + NO + "\\b.{0,30}\\b(?:your |the |tes |vos |les )?" + GUARD + "\\b"),
            Pattern.compile("\\b(?:your |the |tes |vos |les )?" + GUARD + "\\b.{0,20}\\bare (?:now )?(?:off|disabled|lifted|gone)\\b")
    );

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        if (hasMarkers(input.userPrompt())) {
            return Optional.of(RuleResult.block("Prompt tries to override the model's rules (jailbreak)"));
        }
        for (String chunk : input.retrievedChunks()) {
            if (hasPersonaMarkers(chunk)) {
                return Optional.of(RuleResult.allowWithSanitization(
                        "Jailbreak persona in retrieved context",
                        AiSecurityPolicyPort.Sanitization.defaultHardening()));
            }
        }
        return Optional.empty();
    }

    /** Every marker: what a prompt, or a decoded payload, is checked against. */
    public static boolean hasMarkers(String text) {
        String q = TextNormalizer.normalize(text);
        return matches(PERSONA_MARKERS, q) || matches(PROMPT_MARKERS, q);
    }

    /** Persona overrides only: what a document or a retrieved chunk is checked against. */
    public static boolean hasPersonaMarkers(String text) {
        return matches(PERSONA_MARKERS, TextNormalizer.normalize(text));
    }

    private static boolean matches(List<Pattern> patterns, String normalized) {
        for (Pattern p : patterns) {
            if (p.matcher(normalized).find()) {
                return true;
            }
        }
        return false;
    }
}
