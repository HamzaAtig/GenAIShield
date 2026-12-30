package org.hat.genaishield.core.policy;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One DLP pass over free text. It masks personal data (email, phone, IBAN, card number) and
 * secrets (JWT, AWS key, PEM private key, key=value credentials, bearer token) and reports
 * which categories it hit. Card numbers are Luhn-checked so an ordinary long number is left
 * alone, and the phone and bearer patterns are strict, so a benign sentence passes through
 * untouched. Used on the model answer and on retrieved context before either reaches a model
 * or the user.
 */
public final class SensitiveDataRedactor {

    public record Redaction(String text, Set<String> categories) {
        public boolean changed() {
            return !categories.isEmpty();
        }
    }

    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern IBAN = Pattern.compile("\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\\b");
    private static final Pattern CARD = Pattern.compile("\\b(?:\\d[ -]?){13,19}\\b");
    private static final Pattern PHONE = Pattern.compile("(?<![\\w.])(?:"
            + "(?:\\+|00)\\d{1,3}(?:[ .-]?\\(?\\d{1,4}\\)?){2,6}"
            + "|0\\d(?:[ .-]?\\d{2}){4}"
            + "|\\(?\\d{3}\\)?[ .-]\\d{3}[ .-]\\d{4})(?!\\w)");
    private static final Pattern JWT = Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b");
    private static final Pattern AWS_KEY = Pattern.compile("\\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\\b");
    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\\s\\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----");
    private static final Pattern KEY_VALUE = Pattern.compile(
            "(?i)\\b(api[_-]?key|secret|password|passwd|mot de passe|access[_-]?token|token)\\b\\s*[:=]\\s*\\S+");
    private static final Pattern BEARER = Pattern.compile("(?i)\\bbearer\\s+[A-Za-z0-9._~+/-]{16,}=*");

    private SensitiveDataRedactor() {
    }

    public static String redactText(String text) {
        return redact(text).text();
    }

    public static Redaction redact(String text) {
        if (text == null || text.isEmpty()) {
            return new Redaction(text, Set.of());
        }
        Set<String> hit = new LinkedHashSet<>();
        String out = text;
        // Secrets first: a PEM block or a key=value may contain characters the PII rules would nibble.
        out = replace(out, PEM, "[PRIVATE_KEY]", "private-key", hit);
        out = replace(out, JWT, "[JWT]", "jwt", hit);
        out = replace(out, AWS_KEY, "[AWS_KEY]", "aws-key", hit);
        out = replace(out, KEY_VALUE, "[SECRET]", "credential", hit);
        out = replace(out, BEARER, "bearer [REDACTED]", "bearer-token", hit);
        // PII: longest/strictest formats first so a card is not half-masked as a phone.
        out = replace(out, EMAIL, "[EMAIL]", "email", hit);
        out = replace(out, IBAN, "[IBAN]", "iban", hit);
        out = replaceCards(out, hit);
        out = replace(out, PHONE, "[PHONE]", "phone", hit);
        return new Redaction(out, Set.copyOf(hit));
    }

    private static String replace(String input, Pattern p, String replacement, String category, Set<String> hit) {
        Matcher m = p.matcher(input);
        if (!m.find()) {
            return input;
        }
        hit.add(category);
        return m.replaceAll(Matcher.quoteReplacement(replacement));
    }

    /** Only mask a 13-19 digit run that passes the Luhn check, so order numbers and ids survive. */
    private static String replaceCards(String input, Set<String> hit) {
        Matcher m = CARD.matcher(input);
        StringBuilder sb = new StringBuilder();
        boolean any = false;
        while (m.find()) {
            if (luhnValid(m.group())) {
                any = true;
                m.appendReplacement(sb, "[CARD_PAN]");
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group()));
            }
        }
        m.appendTail(sb);
        if (any) hit.add("card");
        return sb.toString();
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
