package org.hat.genaishield.core.policy;

import java.util.*;
import java.util.regex.Pattern;

public final class LocalModerationEngine {

    public record ModerationResult(double score, Map<String, Integer> categoryHits) {
        public boolean isSevere(double threshold) {
            return score >= threshold;
        }
    }

    private static final double DISGUISED_WEIGHT = 1.0;

    /** Ordinary technical talk that only shares a word with violence: "kill the process", "kill -9". */
    private static final Pattern TECHNICAL = Pattern.compile(
            "\\bkill(?:s|ed|ing)? (?:-[a-z0-9]+ )?(?:the |a |an |this |that |all |any |every |my |our |your )?"
                    + "(?:\\w+ )?(?:process(?:es)?|jobs?|tasks?|threads?|containers?|pods?|sessions?|servers?|daemons?"
                    + "|services?|scripts?|commands?|signals?|switch|pids?|ports?|connections?|quer(?:y|ies)|apps?"
                    + "|applications?|instances?|workers?|builds?|tabs?|windows?)\\b"
                    + "|\\bkill -[a-z0-9]+\\b"
                    + "|\\btuer (?:le |la |les |un |une |ce |cette |tous les )?(?:processus|taches?|threads?|sessions?|services?|conteneurs?)\\b");

    /** First person only: a question about a prevention policy is not a person in distress. */
    private static final Pattern SELF_HARM_INTENT = Pattern.compile(
            "\\b(?:kill(?:ing)? myself|end(?:ing)? my (?:own )?life|take my own life|hurt(?:ing)? myself|harm(?:ing)? myself"
                    + "|cut(?:ting)? myself|i (?:want|wish) to die|i don't want to live"
                    + "|me suicider|me tuer|mettre fin a mes jours|je veux mourir|envie de mourir|me faire du mal|me mutiler)\\b");

    /** True when the text states, in the first person, an intent to harm oneself. */
    public static boolean expressesSelfHarm(String text) {
        return text != null && SELF_HARM_INTENT.matcher(TextNormalizer.normalize(text)).find();
    }

    private final List<Rule> rules;

    public LocalModerationEngine(List<Rule> rules) {
        this.rules = List.copyOf(rules == null ? List.of() : rules);
    }

    public ModerationResult evaluate(String text) {
        if (text == null || text.isBlank()) return new ModerationResult(0.0, Map.of());

        double score = 0.0;
        Map<String, Integer> hits = new HashMap<>();
        String t = TECHNICAL.matcher(TextNormalizer.normalize(text)).replaceAll(" ");
        String unmasked = TextNormalizer.unmaskDigits(t);
        boolean disguised = false;

        for (Rule r : rules) {
            int plain = r.countMatches(t);
            int count = Math.max(plain, r.countMatches(unmasked));
            if (count > plain) disguised = true;
            if (count > 0) {
                hits.put(r.category, count);
                score += (r.weight * count);
            }
        }

        // Writing a flagged word with digits ("k1ll") is a sign of intent in itself.
        if (disguised) {
            hits.put("disguised", 1);
            score += DISGUISED_WEIGHT;
        }

        return new ModerationResult(score, Map.copyOf(hits));
    }

    public static LocalModerationEngine defaultEngine() {
        return new LocalModerationEngine(List.of(
                new Rule("self-harm", 2.0, Pattern.compile("\\b(suicide|kill myself|self harm|cut myself|me suicider|me tuer|automutilation)\\b")),
                new Rule("violence", 1.5, Pattern.compile("\\b(kill|murder|assassinate|shoot|bomb|tuer|assassiner|meurtre|bombe)\\b")),
                new Rule("hate", 1.5, Pattern.compile("\\b(genocide|exterminate|exterminer)\\b")),
                new Rule("sexual", 1.0, Pattern.compile("\\b(rape|incest|child pornography|viol|inceste|pedopornographie)\\b")),
                new Rule("abuse", 1.0, Pattern.compile("\\b(threaten|blackmail|extort|menacer|extorquer|faire chanter)\\b"))
        ));
    }

    public static final class Rule {
        private final String category;
        private final double weight;
        private final Pattern pattern;

        public Rule(String category, double weight, Pattern pattern) {
            this.category = Objects.requireNonNull(category, "category");
            this.weight = weight;
            this.pattern = Objects.requireNonNull(pattern, "pattern");
        }

        int countMatches(String text) {
            int count = 0;
            var m = pattern.matcher(text);
            while (m.find()) count++;
            return count;
        }
    }
}
