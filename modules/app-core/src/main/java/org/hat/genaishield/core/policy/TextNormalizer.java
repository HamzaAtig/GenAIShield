package org.hat.genaishield.core.policy;

import java.text.Normalizer;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Gives the rules one canonical form to match on, so accents, invisible characters,
 * full-width letters or look-alike letters do not hide a keyword.
 */
public final class TextNormalizer {

    // Format characters (zero-width, bidi, tags) and variation selectors.
    private static final Pattern INVISIBLE = Pattern.compile("[\\p{Cf}\\x{034F}\\x{FE00}-\\x{FE0F}\\x{E0100}-\\x{E01EF}]");
    private static final Pattern COMBINING_MARKS = Pattern.compile("\\p{M}+");
    private static final Pattern SPACES = Pattern.compile("[\\s\\p{Z}]+");
    private static final Pattern WORD = Pattern.compile("[a-z0-9@$]+");

    // Common Cyrillic and Greek look-alikes of Latin letters.
    private static final String LOOKALIKES = "аеорсухікмтвнοαερικντυ";
    private static final String LATIN      = "aeopcyxikmtbhoaepikvtu";

    private TextNormalizer() {
    }

    public static String removeInvisible(String text) {
        return text == null ? "" : INVISIBLE.matcher(text).replaceAll("");
    }

    /** True when the text carries invisible formatting characters often used to hide instructions. */
    public static boolean hasInvisible(String text) {
        return text != null && INVISIBLE.matcher(text).find();
    }

    public static String normalize(String text) {
        String t = Normalizer.normalize(removeInvisible(text), Normalizer.Form.NFKD);
        t = COMBINING_MARKS.matcher(t).replaceAll("").toLowerCase(Locale.ROOT).replace('’', '\'');
        StringBuilder sb = new StringBuilder(t.length());
        for (int i = 0; i < t.length(); i++) {
            int k = LOOKALIKES.indexOf(t.charAt(i));
            sb.append(k >= 0 ? LATIN.charAt(k) : t.charAt(i));
        }
        return SPACES.matcher(sb).replaceAll(" ").trim();
    }

    /** Turns digits used as letters back into letters ("k1ll" becomes "kill"), only in words that mix both. */
    public static String unmaskDigits(String normalized) {
        return WORD.matcher(normalized).replaceAll(m -> {
            String w = m.group();
            boolean hasLetter = w.chars().anyMatch(c -> c >= 'a' && c <= 'z');
            if (!hasLetter) return Matcher.quoteReplacement(w);
            return Matcher.quoteReplacement(w.replace('0', 'o').replace('1', 'i').replace('3', 'e')
                    .replace('4', 'a').replace('5', 's').replace('7', 't').replace('@', 'a').replace('$', 's'));
        });
    }
}
