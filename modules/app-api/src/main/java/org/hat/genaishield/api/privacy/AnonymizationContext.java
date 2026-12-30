package org.hat.genaishield.api.privacy;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Holds, for one request, the personal data taken out of the question and the token that stands
 * for each value. The answer is given back to the caller with the tokens restored.
 *
 * <p>Only personal data is registered here. A secret found in the question is masked one way by
 * the DLP engine and never comes back. Each token carries a random part drawn for this request,
 * so a retrieved document or a model cannot forge a token it has not seen.
 */
public class AnonymizationContext {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final String nonce;
    private final Map<String, String> tokenToOriginal = new LinkedHashMap<>();
    private final Map<SensitiveType, Integer> counters = new LinkedHashMap<>();

    public AnonymizationContext() {
        byte[] bytes = new byte[4];
        RANDOM.nextBytes(bytes);
        this.nonce = HexFormat.of().formatHex(bytes);
    }

    public String register(SensitiveType type, String originalValue) {
        int next = counters.compute(type, (k, v) -> v == null ? 1 : v + 1);
        String token = "[[GS_" + type.name() + "_" + next + "_" + nonce + "]]";
        tokenToOriginal.put(token, originalValue);
        return token;
    }

    public String restore(String text) {
        if (text == null || text.isBlank() || tokenToOriginal.isEmpty()) {
            return text;
        }
        String out = text;
        for (Map.Entry<String, String> e : tokenToOriginal.entrySet()) {
            out = out.replace(e.getKey(), e.getValue());
        }
        return out;
    }
}
