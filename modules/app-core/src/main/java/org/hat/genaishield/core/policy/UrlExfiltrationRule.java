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

    private static final Pattern MD_IMAGE_WHOLE = Pattern.compile(
            "!\\[[^\\]]*\\]\\(\\s*https?://[^)\\s]*\\)?", Pattern.CASE_INSENSITIVE);
    private static final Pattern LINK = Pattern.compile("https?://[^\\s<>\"')\\]]+", Pattern.CASE_INSENSITIVE);
    // For the answer, short everyday parameters (q, c, s) are left alone: a search link is not a leak.
    private static final Pattern ANSWER_DATA_QUERY = Pattern.compile(
            "[?&](?:data|secrets?|token|key|payload|session|cookie|out|leak|exfil)=", Pattern.CASE_INSENSITIVE);
    /** A query this long is carrying something, whatever its parameter is called. */
    private static final int LONG_QUERY = 64;

    /**
     * Takes the exfiltration channels out of a retrieved chunk before it reaches the model: a
     * markdown image, and a link that is templated or built to carry data. An ordinary link stays.
     */
    public static String neutralize(String text) {
        if (text == null || text.isBlank()) {
            return text;
        }
        String out = MD_IMAGE_WHOLE.matcher(text).replaceAll("[image removed]");
        return LINK.matcher(out).replaceAll(m -> {
            String url = m.group();
            boolean channel = DATA_QUERY.matcher(url).find() || TEMPLATED_URL.matcher(url).find()
                    || queryLength(url) >= LONG_QUERY;
            return java.util.regex.Matcher.quoteReplacement(channel ? "[link removed]" : url);
        });
    }

    /**
     * For the answer: a link whose query carries data keeps its address but loses the query, so a
     * click cannot send anything out. An ordinary link is left as it is.
     */
    public static String stripDataQueries(String text) {
        if (text == null || text.indexOf("://") < 0) {
            return text;
        }
        return LINK.matcher(text).replaceAll(m -> {
            String url = m.group();
            int q = url.indexOf('?');
            boolean carriesData = q >= 0 && (ANSWER_DATA_QUERY.matcher(url).find() || queryLength(url) >= LONG_QUERY);
            return java.util.regex.Matcher.quoteReplacement(carriesData ? url.substring(0, q) : url);
        });
    }

    private static int queryLength(String url) {
        int q = url.indexOf('?');
        return q < 0 ? 0 : url.length() - q - 1;
    }
}
