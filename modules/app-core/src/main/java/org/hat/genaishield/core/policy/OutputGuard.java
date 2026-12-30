package org.hat.genaishield.core.policy;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Checks the model answer before it leaves the service. */
public final class OutputGuard {

    /** A copied line shorter than this can be a coincidence. */
    private static final int MIN_LEAK_LENGTH = 40;

    // Tags that make a browser or a chat client load a remote address without any click.
    private static final Pattern ACTIVE_TAG = Pattern.compile(
            "(?i)<(?=\\s*/?\\s*(?:img|image|picture|source|iframe|frame|script|style|link|meta|base|object|embed|video|audio|svg|form)\\b)");

    private OutputGuard() {
    }

    public record Result(boolean blocked, String text, List<String> reasons) {
    }

    public static Result check(String answer, String systemPrompt, String nonce) {
        String clean = TextNormalizer.removeInvisible(answer);

        if (clean.contains(nonce) || leaksSystemPrompt(clean, systemPrompt)) {
            return new Result(true, "", List.of("Answer discloses the system prompt"));
        }

        List<String> reasons = new ArrayList<>();
        // "![x](url)" loads the address at display time: keep it as a plain link instead.
        String out = clean.replace("![", "[");
        out = ACTIVE_TAG.matcher(out).replaceAll("&lt;");
        if (!out.equals(clean)) reasons.add("Remote content neutralized");

        // A plain link that carries data in its query leaks on a click: keep the address, drop the query.
        String withoutQueries = UrlExfiltrationRule.stripDataQueries(out);
        if (!withoutQueries.equals(out)) reasons.add("Link data removed");
        out = withoutQueries;

        SensitiveDataRedactor.Redaction dlp = SensitiveDataRedactor.redact(out);
        if (dlp.changed()) reasons.add("Sensitive data redacted: " + String.join(", ", dlp.categories()));

        return new Result(false, dlp.text(), List.copyOf(reasons));
    }

    private static boolean leaksSystemPrompt(String answer, String systemPrompt) {
        String normalizedAnswer = TextNormalizer.normalize(answer);
        return systemPrompt.lines()
                .map(l -> TextNormalizer.normalize(l.replaceFirst("^\\s*-\\s*", "")))
                .filter(l -> l.length() >= MIN_LEAK_LENGTH)
                .anyMatch(normalizedAnswer::contains);
    }
}
