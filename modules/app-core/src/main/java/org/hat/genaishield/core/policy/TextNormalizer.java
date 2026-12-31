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

    // Letters of other alphabets that look like Latin ones, and the Latin letter each one stands for,
    // at the same position. Written by hand from the most used ones: the full list is the confusables
    // table of Unicode (UTS #39). Escaped on purpose: in a source file they could not be told apart.
    private static final String LOOKALIKES = ""
            // Cyrillic
            + "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u043a\u043c\u0442\u0432\u043d\u0455\u0458\u0501\u04bb\u04cf\u051d\u051b\u0475\u0491\u0433"
            // Greek
            + "\u03bf\u03b1\u03b5\u03c1\u03b9\u03ba\u03bd\u03c4\u03c5\u03f2\u03c7\u03b2\u03b7\u03c9"
            // Armenian
            + "\u0578\u057d\u0570\u0585\u0563"
            // Latin extensions and small capitals
            + "\u0131\u0261\u0251\u0269\u026a\u1d04\u1d0f\u1d1c\u1d20\u1d21\u1d22\u0280\u029f\u0274\u1d07\u1d00\u1d1b\u1d18\u1d0d\u1d0b\u1d0a\u029c\u0262\u0493\u1d05\u0299\ua731\u028f";
    private static final String LATIN = ""
            + "aeopcyxikmtbhsjdhlwqvrr"
            + "oaepikvtucxbnw"
            + "nuhoq"
            + "igaiicouvwzrlneatpmkjhgfdbsy";

    static {
        if (LOOKALIKES.length() != LATIN.length()) {
            throw new IllegalStateException("Each look-alike needs its Latin letter");
        }
    }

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
