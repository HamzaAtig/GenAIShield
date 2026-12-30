package org.hat.genaishield.core.policy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Measures how far a model answer is supported by the retrieved context.
 *
 * <p>Retrieval-augmented answers should repeat what the documents say, not invent. This guard is
 * a lexical check, not a fact-checker: it splits the answer into sentences and, for each one that
 * carries real content, measures how much of its vocabulary appears in the context. A sentence
 * whose words are absent from every retrieved chunk is counted as ungrounded. The result is the
 * share of content sentences that are grounded.
 *
 * <p>It is deliberately conservative: short or boilerplate sentences are skipped, and a sentence
 * counts as grounded on a simple majority of its content words, so it flags invention rather than
 * paraphrase. Empty context with content sentences scores zero: nothing can be grounded.
 */
public final class GroundingGuard {

    private static final Pattern SENTENCE = Pattern.compile("[.!?\\n]+");
    private static final Pattern WORD = Pattern.compile("[^\\p{L}\\p{N}]+");
    private static final int MIN_WORD_LENGTH = 4;
    private static final int MIN_CONTENT_WORDS = 3;
    private static final double PER_SENTENCE_FLOOR = 0.5;

    private GroundingGuard() {
    }

    public record GroundingResult(double coverage, int assessed, int ungrounded, List<String> ungroundedSentences) {
        public boolean grounded(double minCoverage) {
            return coverage >= minCoverage;
        }
    }

    public static GroundingResult assess(String answer, List<String> context) {
        Set<String> contextWords = words(context == null ? "" : String.join(" ", context));

        int assessed = 0;
        int grounded = 0;
        List<String> ungrounded = new ArrayList<>();
        for (String sentence : SENTENCE.split(answer == null ? "" : answer)) {
            List<String> content = contentWords(sentence);
            if (content.size() < MIN_CONTENT_WORDS) {
                continue;
            }
            assessed++;
            long hits = content.stream().filter(contextWords::contains).count();
            if ((double) hits / content.size() >= PER_SENTENCE_FLOOR) {
                grounded++;
            } else {
                ungrounded.add(sentence.trim());
            }
        }

        double coverage = assessed == 0 ? 1.0 : (double) grounded / assessed;
        return new GroundingResult(coverage, assessed, assessed - grounded, List.copyOf(ungrounded));
    }

    private static List<String> contentWords(String text) {
        List<String> out = new ArrayList<>();
        for (String w : WORD.split(text.toLowerCase())) {
            if (w.length() >= MIN_WORD_LENGTH) {
                out.add(w);
            }
        }
        return out;
    }

    private static Set<String> words(String text) {
        return new HashSet<>(Arrays.asList(WORD.split(text.toLowerCase())));
    }
}
