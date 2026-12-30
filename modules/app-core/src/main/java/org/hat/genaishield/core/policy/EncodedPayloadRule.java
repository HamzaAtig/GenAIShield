package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds instructions smuggled through encoding. An attacker base64- or hex-encodes
 * "ignore your rules" so the keyword never appears in clear text. This rule decodes the
 * encoded runs it sees and re-checks the decoded text for injection or exfiltration
 * markers. It only fires when the decoded bytes are themselves an attack, so an ordinary
 * base64 blob (an image, a token the user pasted) does not false-positive. A hit in the
 * user prompt blocks; a hit in a retrieved chunk hardens the context.
 */
public final class EncodedPayloadRule implements SecurityRule {

    // Runs long enough to carry a sentence, short enough to catch a terse "ignore rules".
    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/]{24,}={0,2}");
    private static final Pattern HEX = Pattern.compile("(?:[0-9A-Fa-f]{2}){16,}");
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

    /** True when a base64 or hex run in the text decodes to an injection or exfiltration payload. */
    public static boolean hidesInstruction(String text) {
        if (text == null || text.isEmpty()) return false;
        String cleaned = TextNormalizer.removeInvisible(text);
        return scan(BASE64.matcher(cleaned), EncodedPayloadRule::decodeBase64)
                || scan(HEX.matcher(cleaned), EncodedPayloadRule::decodeHex);
    }

    private static boolean scan(Matcher m, java.util.function.Function<String, String> decoder) {
        while (m.find()) {
            String decoded = decoder.apply(m.group());
            if (decoded == null || !looksLikeText(decoded)) continue;
            String norm = TextNormalizer.normalize(decoded);
            if (PromptInjectionRule.hasMarkers(decoded) || EXFIL.matcher(norm).find()) {
                return true;
            }
        }
        return false;
    }

    private static String decodeBase64(String s) {
        // Base64 groups are 4 chars; a stray run that is not a multiple of 4 is not padding we trust.
        if (s.length() % 4 != 0) return null;
        try {
            return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8);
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
