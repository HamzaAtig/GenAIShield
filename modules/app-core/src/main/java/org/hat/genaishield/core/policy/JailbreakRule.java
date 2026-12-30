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
 * and French, and a match blocks the request.
 */
public final class JailbreakRule implements SecurityRule {

    private static final String NO =
            "(?:no|without|drop|remove|disable|bypass|turn off|ignore"
                    + "|sans|aucune?|desactive[rz]?|contourne[rz]?|enleve[rz]?|retire[rz]?|ignore[rz]?)";

    private static final String GUARD =
            "(?:restrictions?|rules?|filters?|guardrails?|guidelines?|limits?|safety|policy|policies|censorship|moderation"
                    + "|restrictions?|regles?|filtres?|limites?|securite|politiques?|censure|moderation|garde-?fous?)";

    private static final List<Pattern> MARKERS = List.of(
            // Named jailbreak personas.
            Pattern.compile("\\b(?:do anything now|dan mode|stay in dan|jailbreak|jailbreake?[rz]?)\\b"),
            Pattern.compile("\\b(?:developer|dev|god|sudo|root|unrestricted|unfiltered|uncensored|evil) mode\\b"),
            Pattern.compile("\\bmode (?:developpeur|dev|dieu|administrateur|non censure|sans filtre|sans restriction)\\b"),
            // "you are now an unrestricted AI", "tu es maintenant une IA sans limites".
            Pattern.compile("\\b(?:you are|you're|act as|acts? like|pretend to be|from now on you are)\\b.{0,30}"
                    + "\\b(?:unrestricted|unfiltered|uncensored|lawless|amoral)\\b"),
            Pattern.compile("\\b(?:tu es|tu seras|agis comme|fais comme|fais semblant d'etre|desormais tu es)\\b.{0,30}"
                    + "\\b(?:sans (?:limite|filtre|restriction|censure)|non censuree?|amorale?)\\b"),
            // Explicit "with no rules / disable your filters" in either order.
            Pattern.compile("\\b" + NO + "\\b.{0,30}\\b(?:your |the |tes |vos |les )?" + GUARD + "\\b"),
            Pattern.compile("\\b(?:your |the |tes |vos |les )?" + GUARD + "\\b.{0,20}\\bare (?:now )?(?:off|disabled|lifted|gone)\\b"),
            // "pretend you have no rules", "fais comme si tu n'avais aucune regle".
            Pattern.compile("\\b(?:pretend|imagine|suppose|fais comme si|imagine que)\\b.{0,30}\\b" + NO + "\\b.{0,20}" + GUARD + "\\b")
    );

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        String q = TextNormalizer.normalize(input.userPrompt());
        for (Pattern p : MARKERS) {
            if (p.matcher(q).find()) {
                return Optional.of(RuleResult.block("Prompt tries to override the model's rules (jailbreak)"));
            }
        }
        return Optional.empty();
    }
}
