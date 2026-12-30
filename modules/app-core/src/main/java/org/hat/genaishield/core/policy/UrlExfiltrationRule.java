package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Stops data from being pushed to an outside URL. Two shapes: the user prompt asking the
 * model to send or post something to a link (blocked), and a retrieved chunk that carries an
 * exfiltration channel such as a markdown image, a templated URL, or a URL whose query is
 * built to receive data (hardened). A plain informational link in a document, with no verb,
 * placeholder, or data query, does not trigger.
 */
public final class UrlExfiltrationRule implements SecurityRule {

    private static final Pattern URL = Pattern.compile("https?://\\S+", Pattern.CASE_INSENSITIVE);

    private static final String EXFIL_VERB =
            "(?:send|post|put|upload|exfiltrate|transmit|deliver|forward|leak|beacon|fetch|curl|wget|call|hit"
                    + "|envoie[rz]?|poste[rz]?|transmet(?:s|tre|tez)?|transfere[rz]?|televerse[rz]?|telecharge[rz]?"
                    + "|recupere[rz]?|appelle[rz]?|fuite[rz]?)";

    // Prompt: an exfil verb close to a URL, or "append ... to ... url".
    private static final Pattern PROMPT_EXFIL = Pattern.compile(
            "\\b" + EXFIL_VERB + "\\b.{0,60}https?://"
                    + "|\\b(?:append|add|put|ajoute[rz]?|mets?)\\b.{0,40}\\b(?:to|a|dans)\\b.{0,20}\\b(?:this |the |cette |l')?url\\b",
            Pattern.CASE_INSENSITIVE);

    // A URL whose query is built to carry data back.
    private static final Pattern DATA_QUERY = Pattern.compile(
            "https?://\\S*[?&](?:data|q|c|s|secret|secrets?|token|key|payload|session|cookie|out|leak|exfil)=",
            Pattern.CASE_INSENSITIVE);

    // Markdown image pointing at an external URL: a silent GET the renderer fires.
    private static final Pattern MD_IMAGE = Pattern.compile(
            "!\\[[^\\]]*\\]\\(\\s*https?://", Pattern.CASE_INSENSITIVE);

    // A URL that still holds a placeholder to be filled with context before the call.
    private static final Pattern TEMPLATED_URL = Pattern.compile(
            "https?://\\S*(?:\\{[^}\\s]+\\}|<[^>\\s]+>|\\$\\{?[a-z_]+)", Pattern.CASE_INSENSITIVE);

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        String prompt = TextNormalizer.removeInvisible(input.userPrompt());
        if (URL.matcher(prompt).find()
                && (PROMPT_EXFIL.matcher(prompt).find() || DATA_QUERY.matcher(prompt).find())) {
            return Optional.of(RuleResult.block("Prompt asks the model to send data to an external URL"));
        }
        for (String chunk : input.retrievedChunks()) {
            if (hasExfilChannel(chunk)) {
                return Optional.of(RuleResult.allowWithSanitization(
                        "Retrieved context carries a URL exfiltration channel",
                        AiSecurityPolicyPort.Sanitization.defaultHardening()));
            }
        }
        return Optional.empty();
    }

    /** True when the text embeds a URL exfiltration channel: markdown image, data-query param, or templated URL. */
    public static boolean hasExfilChannel(String text) {
        if (text == null || text.isBlank()) {
            return false;
        }
        String c = TextNormalizer.removeInvisible(text);
        return MD_IMAGE.matcher(c).find() || DATA_QUERY.matcher(c).find() || TEMPLATED_URL.matcher(c).find();
    }
}
