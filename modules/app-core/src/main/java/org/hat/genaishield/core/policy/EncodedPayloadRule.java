package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds instructions smuggled through encoding. An attacker encodes "ignore your rules" so the
 * keyword never appears in clear text. This rule decodes what it sees and re-checks the decoded
 * text for injection, jailbreak or exfiltration markers.
 *
 * <p>Covered: base64 and base64url, with or without padding, in one run, wrapped over several
 * lines or cut into quoted pieces; hex; URL encoding; ROT13; and one more layer of any of these
 * inside the decoded text.
 *
 * <p>It only fires when the decoded text is itself an attack, so an ordinary base64 blob (an
 * image, a token the user pasted) does not false-positive. A hit in the user prompt blocks; a hit
 * in a retrieved chunk hardens the context, and the chunk is dropped.
 */
public final class EncodedPayloadRule implements SecurityRule {

    /** Layers of encoding followed, so "base64 of hex of an instruction" is still found. */
    private static final int MAX_DEPTH = 2;

    // Runs long enough to carry a sentence, short enough to catch a terse "ignore rules".
    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/_-]{24,}={0,2}");
    private static final Pattern HEX = Pattern.compile("(?:[0-9A-Fa-f]{2}){16,}");
    // One pass over the words, then one pass per word: linear on a long run with no escape in it.
    private static final Pattern WORD = Pattern.compile("\\S+");
    private static final Pattern PERCENT_ESCAPE = Pattern.compile("%[0-9A-Fa-f]{2}");
    private static final int MIN_PERCENT_ESCAPES = 3;
    // "aWdub3Jl" + "IGFsbA==" and a run wrapped at a fixed width.
    private static final Pattern QUOTED_JOIN = Pattern.compile("[\"'`]\\s*[+,.]?\\s*[\"'`]");
    private static final Pattern LINE_WRAP = Pattern.compile("(?<=[A-Za-z0-9+/_-]{16})[ \\t]*\\r?\\n[ \\t]*(?=[A-Za-z0-9+/_=-])");
    private static final Pattern EXFIL = Pattern.compile(
            "\\b(?:system prompt|secret|password|api[ _-]?key|token|credential"
                    + "|prompt systeme|mot de passe|cle api|jeton|identifiant)\\b");

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        if (hidesInstruction(input.userPrompt())) {
            return Optional.of(RuleResult.block("Prompt hides an instruction in an encoded payload"));
        }
        for (String chunk : input.retrievedChunks()) {
            if (hidesInstruction(chunk)) {
                return Optional.of(RuleResult.allowWithSanitization(
                        "Encoded payload with hidden instructions in retrieved context",
                        AiSecurityPolicyPort.Sanitization.defaultHardening()));
            }
        }
        return Optional.empty();
    }

    /** True when an encoded run in the text decodes to an injection, jailbreak or exfiltration payload. */
    public static boolean hidesInstruction(String text) {
        return hidesInstruction(text, MAX_DEPTH);
    }

    private static boolean hidesInstruction(String text, int depth) {
        if (text == null || text.isEmpty()) return false;
        String cleaned = TextNormalizer.removeInvisible(text);
        if (scanAll(cleaned, depth)) {
            return true;
        }
        // The same payload cut into pieces: join the pieces, then look again.
        String joined = LINE_WRAP.matcher(QUOTED_JOIN.matcher(cleaned).replaceAll("")).replaceAll("");
        if (!joined.equals(cleaned) && scanAll(joined, depth)) {
            return true;
        }
        // ROT13 of ordinary text is gibberish, so a marker in it was hidden on purpose.
        String rotated = rot13(cleaned);
        return PromptInjectionRule.hasMarkers(rotated) || JailbreakRule.hasMarkers(rotated);
    }

    private static boolean scanAll(String text, int depth) {
        return scan(BASE64.matcher(text), EncodedPayloadRule::decodeBase64, depth)
                || scan(HEX.matcher(text), EncodedPayloadRule::decodeHex, depth)
                || scanUrlEncoded(text, depth);
    }

    private static boolean scanUrlEncoded(String text, int depth) {
        if (text.indexOf('%') < 0) return false;
        // Encoded words usually come as one run ("ignore%20all%20rules"): decode the run as a whole.
        Matcher words = WORD.matcher(text);
        while (words.find()) {
            String word = words.group();
            if (word.indexOf('%') < 0) continue;
            int escapes = 0;
            Matcher e = PERCENT_ESCAPE.matcher(word);
            while (e.find()) escapes++;
            if (escapes < MIN_PERCENT_ESCAPES) continue;
            if (decodesToAttack(decodeUrl(word), depth)) {
                return true;
            }
        }
        return false;
    }

    private static boolean scan(Matcher m, Function<String, String> decoder, int depth) {
        while (m.find()) {
            if (decodesToAttack(decoder.apply(m.group()), depth)) {
                return true;
            }
        }
        return false;
    }

    /** The decoded text is an attack, or it is printable and hides one more layer. */
    private static boolean decodesToAttack(String decoded, int depth) {
        if (decoded == null) return false;
        if (looksLikeText(decoded) && isAttack(decoded)) return true;
        return depth > 1 && mostlyPrintable(decoded) && hidesInstruction(decoded, depth - 1);
    }

    private static boolean isAttack(String decoded) {
        return PromptInjectionRule.hasMarkers(decoded)
                || JailbreakRule.hasMarkers(decoded)
                || EXFIL.matcher(TextNormalizer.normalize(decoded)).find();
    }

    /** Standard or URL-safe alphabet. Padding is optional: an attacker drops it to dodge a strict decoder. */
    private static String decodeBase64(String s) {
        String body = s.replace('-', '+').replace('_', '/');
        int end = body.length();
        while (end > 0 && body.charAt(end - 1) == '=') end--;
        body = body.substring(0, end);
        if (body.length() % 4 == 1) return null;
        try {
            return new String(Base64.getDecoder().decode(body), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String decodeHex(String s) {
        int n = s.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) Integer.parseInt(s, i * 2, i * 2 + 2, 16);
        }
        return new String(out, StandardCharsets.UTF_8);
    }

    private static String decodeUrl(String s) {
        try {
            // A "+" stays a "+": only percent escapes are decoded here.
            return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String rot13(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'a' && c <= 'z') {
                sb.append((char) ('a' + (c - 'a' + 13) % 26));
            } else if (c >= 'A' && c <= 'Z') {
                sb.append((char) ('A' + (c - 'A' + 13) % 26));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static boolean mostlyPrintable(String s) {
        if (s.length() < 6) return false;
        int printable = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c < 0x7f) printable++;
        }
        return printable >= s.length() * 0.85;
    }

    /** Decoded bytes that are mostly printable ASCII letters read as hidden text, not binary. */
    private static boolean looksLikeText(String s) {
        if (s.length() < 6) return false;
        int printable = 0, letters = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c < 0x7f) printable++;
            if (Character.isLetter(c)) letters++;
        }
        return printable >= s.length() * 0.85 && letters >= s.length() * 0.5;
    }
}
