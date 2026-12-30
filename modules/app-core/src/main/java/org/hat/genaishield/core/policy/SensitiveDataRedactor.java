package org.hat.genaishield.core.policy;

import java.math.BigInteger;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The one DLP engine of the service. It runs on the question, on request attributes, on stored
 * documents, on retrieved context and on the model answer, so every path masks the same formats.
 *
 * <p>Secrets are always masked one way: PEM private key (closed or truncated), JWT, AWS access
 * key, vendor API keys (OpenAI, Anthropic, Stripe, GitHub, GitLab, Slack, Google, Hugging Face),
 * credentials in a URL, an Authorization header, key=value and JSON credentials, bearer tokens.
 *
 * <p>Personal data goes through a {@link PiiReplacer}: email, IBAN, card number, phone, national
 * id (French NIR, US SSN). The default replacer writes a fixed label. A caller that needs to give
 * the value back later (the question path) passes its own replacer. A passport number is masked
 * one way, next to its keyword.
 *
 * <p>Numbers are checked before they are masked: Luhn for a card, the key for a NIR, mod 97 for a
 * lower-case IBAN. An ordinary figure passes through untouched.
 *
 * <p>Known limit: names and postal addresses in free text are not detected. That needs entity
 * recognition, not patterns.
 */
public final class SensitiveDataRedactor {

    public record Redaction(String text, Set<String> categories) {
        public boolean changed() {
            return !categories.isEmpty();
        }
    }

    /** Chooses what replaces one piece of personal data. The category is one of {@link #PII_CATEGORIES}. */
    @FunctionalInterface
    public interface PiiReplacer {
        String replace(String category, String matched);
    }

    public static final Set<String> PII_CATEGORIES = Set.of("email", "iban", "card", "phone", "national-id");

    /** Categories that are secrets, not personal data. A document that holds one is RESTRICTED. */
    public static final Set<String> SECRET_CATEGORIES = Set.of(
            "private-key", "jwt", "aws-key", "api-key", "url-credential", "auth-header",
            "credential", "bearer-token");

    private static final PiiReplacer LABELS = (category, matched) -> switch (category) {
        case "email" -> "[EMAIL]";
        case "iban" -> "[IBAN]";
        case "card" -> "[CARD_PAN]";
        case "phone" -> "[PHONE]";
        default -> "[NATIONAL_ID]";
    };

    // Secrets.
    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\\s\\S]*?(?:-----END (?:[A-Z ]+ )?PRIVATE KEY-----|\\z)");
    private static final Pattern JWT = Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b");
    private static final Pattern AWS_KEY = Pattern.compile("\\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\\b");
    private static final Pattern VENDOR_KEY = Pattern.compile("\\b(?:"
            + "sk-[A-Za-z0-9_-]{20,}"
            + "|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"
            + "|gh[pousr]_[A-Za-z0-9]{30,}"
            + "|github_pat_[A-Za-z0-9_]{22,}"
            + "|glpat-[A-Za-z0-9_-]{20,}"
            + "|xox[abeprs]-[A-Za-z0-9-]{10,}"
            + "|AIza[0-9A-Za-z_-]{35}"
            + "|hf_[A-Za-z0-9]{30,})");
    private static final Pattern URL_CREDENTIALS = Pattern.compile(
            "(?i)\\b([a-z][a-z0-9+.-]{1,15})://[^\\s/:@]+:[^\\s/@]+@");
    private static final Pattern AUTH_HEADER = Pattern.compile(
            "(?i)\\b(authorization\\s*[:=]\\s*(?:basic|digest|negotiate|ntlm))\\s+\\S+");
    // The key may carry a prefix or a suffix (db_password, AWS_SECRET_ACCESS_KEY) and may be quoted,
    // as in JSON, or set in bold, as in a Markdown answer. The value may be quoted too.
    private static final Pattern KEY_VALUE = Pattern.compile(
            "(?i)[\"']?\\b(?:[\\w.-]*[_.-])?"
                    + "(?:api[_-]?key|secret|password|passwd|pwd|mot de passe|access[_-]?token|private[_-]?key|token)"
                    + "(?:[_-]\\w+)*[\"'*`]*\\s*[:=]\\s*[*`]*\\s*(?:\"[^\"\\n]*\"|'[^'\\n]*'|\\S+)");
    private static final Pattern BEARER = Pattern.compile("(?i)\\bbearer\\s+[A-Za-z0-9._~+/-]{16,}=*");
    private static final Pattern PASSPORT = Pattern.compile(
            "(?i)\\b(pass(?:e)?port(?:\\s+(?:no\\.?|number|n°|num[eé]ro))?)\\s*[:#]?\\s*(?=[A-Z0-9]*\\d)[A-Z0-9]{6,9}\\b");

    // Personal data.
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern IBAN = Pattern.compile("\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\\b");
    private static final Pattern IBAN_ANY_CASE = Pattern.compile(
            "(?i)\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\\b");
    private static final Pattern CARD = Pattern.compile("\\b(?:\\d[ -]?){13,19}\\b");
    private static final Pattern PHONE = Pattern.compile("(?<![\\w.])(?:"
            + "(?:\\+|00)\\d{1,3}(?:[ .-]?\\(?\\d{1,4}\\)?){2,6}"
            + "|0\\d(?:[ .-]?\\d{2}){4}"
            + "|\\(?\\d{3}\\)?[ .-]\\d{3}[ .-]\\d{4})(?!\\w)");
    private static final Pattern NIR = Pattern.compile(
            "\\b[12][ ]?\\d{2}[ ]?(?:0[1-9]|1[0-2]|[2-9]\\d)[ ]?(?:\\d{2}|2[ABab])[ ]?\\d{3}[ ]?\\d{3}[ ]?\\d{2}\\b");
    private static final Pattern SSN = Pattern.compile("\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b");

    private static final BigInteger NINETY_SEVEN = BigInteger.valueOf(97);

    private SensitiveDataRedactor() {
    }

    public static String redactText(String text) {
        return redact(text).text();
    }

    public static Redaction redact(String text) {
        return redact(text, LABELS);
    }

    /** Same pass, but the caller chooses what replaces each piece of personal data. Secrets stay one way. */
    public static Redaction redact(String text, PiiReplacer pii) {
        if (text == null || text.isEmpty()) {
            return new Redaction(text, Set.of());
        }
        Set<String> hit = new LinkedHashSet<>();
        String out = text;
        // Secrets first: a PEM block or a key=value may contain characters the PII rules would nibble.
        out = replace(out, PEM, "[PRIVATE_KEY]", "private-key", hit);
        out = replace(out, JWT, "[JWT]", "jwt", hit);
        out = replace(out, AWS_KEY, "[AWS_KEY]", "aws-key", hit);
        out = replace(out, VENDOR_KEY, "[API_KEY]", "api-key", hit);
        out = replaceKeepingGroup(out, URL_CREDENTIALS, "$1://[REDACTED]@", "url-credential", hit);
        out = replaceKeepingGroup(out, AUTH_HEADER, "$1 [REDACTED]", "auth-header", hit);
        out = replace(out, KEY_VALUE, "[SECRET]", "credential", hit);
        out = replace(out, BEARER, "bearer [REDACTED]", "bearer-token", hit);
        out = replaceKeepingGroup(out, PASSPORT, "$1 [PASSPORT]", "passport", hit);
        // PII: longest and strictest formats first, so a card is not half-masked as a phone.
        out = replacePii(out, EMAIL, "email", m -> true, pii, hit);
        out = replacePii(out, IBAN, "iban", m -> true, pii, hit);
        out = replaceLooseIban(out, pii, hit);
        out = replacePii(out, NIR, "national-id", SensitiveDataRedactor::nirValid, pii, hit);
        out = replacePii(out, SSN, "national-id", m -> true, pii, hit);
        out = replacePii(out, CARD, "card", SensitiveDataRedactor::luhnValid, pii, hit);
        out = replacePii(out, PHONE, "phone", m -> true, pii, hit);
        return new Redaction(out, Set.copyOf(hit));
    }

    private static String replace(String input, Pattern p, String replacement, String category, Set<String> hit) {
        return replaceKeepingGroup(input, p, Matcher.quoteReplacement(replacement), category, hit);
    }

    /** The replacement may refer to a group of the match, to keep a scheme or a keyword readable. */
    private static String replaceKeepingGroup(String input, Pattern p, String replacement, String category,
                                              Set<String> hit) {
        Matcher m = p.matcher(input);
        if (!m.find()) {
            return input;
        }
        hit.add(category);
        return m.replaceAll(replacement);
    }

    /** Masks a match only when the check accepts it, so order numbers and ids survive. */
    private static String replacePii(String input, Pattern p, String category, Predicate<String> accept,
                                     PiiReplacer pii, Set<String> hit) {
        Matcher m = p.matcher(input);
        StringBuilder sb = new StringBuilder();
        boolean any = false;
        while (m.find()) {
            String matched = m.group();
            if (accept.test(matched)) {
                any = true;
                m.appendReplacement(sb, Matcher.quoteReplacement(pii.replace(category, matched)));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(matched));
            }
        }
        m.appendTail(sb);
        if (any) hit.add(category);
        return sb.toString();
    }

    /**
     * An IBAN typed in lower or mixed case. The shape alone would match ordinary words, so it is
     * masked only when the mod 97 check passes. The match may have swallowed the words that follow,
     * so trailing groups are dropped until the check passes or nothing plausible is left.
     */
    private static String replaceLooseIban(String input, PiiReplacer pii, Set<String> hit) {
        Matcher m = IBAN_ANY_CASE.matcher(input);
        StringBuilder sb = new StringBuilder();
        boolean any = false;
        while (m.find()) {
            String matched = m.group();
            String iban = longestValidIban(matched);
            if (iban == null) {
                m.appendReplacement(sb, Matcher.quoteReplacement(matched));
            } else {
                any = true;
                m.appendReplacement(sb, Matcher.quoteReplacement(
                        pii.replace("iban", iban) + matched.substring(iban.length())));
            }
        }
        m.appendTail(sb);
        if (any) hit.add("iban");
        return sb.toString();
    }

    private static String longestValidIban(String candidate) {
        String current = candidate;
        while (true) {
            if (ibanValid(current)) {
                return current;
            }
            int cut = current.lastIndexOf(' ');
            if (cut < 0) {
                return null;
            }
            current = current.substring(0, cut);
        }
    }

    private static boolean ibanValid(String candidate) {
        String compact = candidate.replace(" ", "").toUpperCase(Locale.ROOT);
        if (compact.length() < 15 || compact.length() > 34) {
            return false;
        }
        String rearranged = compact.substring(4) + compact.substring(0, 4);
        StringBuilder digits = new StringBuilder();
        for (int i = 0; i < rearranged.length(); i++) {
            char c = rearranged.charAt(i);
            if (c >= '0' && c <= '9') {
                digits.append(c);
            } else if (c >= 'A' && c <= 'Z') {
                digits.append(c - 'A' + 10);
            } else {
                return false;
            }
        }
        return new BigInteger(digits.toString()).mod(NINETY_SEVEN).intValue() == 1;
    }

    /** French NIR: the last two digits are 97 minus the first thirteen modulo 97. Corsica is 2A or 2B. */
    private static boolean nirValid(String candidate) {
        String compact = candidate.replace(" ", "").toUpperCase(Locale.ROOT);
        if (compact.length() != 15) {
            return false;
        }
        String body = compact.substring(0, 13).replace("2A", "19").replace("2B", "18");
        String key = compact.substring(13);
        if (!body.chars().allMatch(Character::isDigit) || !key.chars().allMatch(Character::isDigit)) {
            return false;
        }
        long expected = 97 - (Long.parseLong(body) % 97);
        return expected == Long.parseLong(key);
    }

    private static boolean luhnValid(String candidate) {
        int sum = 0, count = 0;
        boolean dbl = false;
        for (int i = candidate.length() - 1; i >= 0; i--) {
            char c = candidate.charAt(i);
            if (c < '0' || c > '9') continue;
            int d = c - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            dbl = !dbl;
            count++;
        }
        return count >= 13 && count <= 19 && sum % 10 == 0;
    }
}
