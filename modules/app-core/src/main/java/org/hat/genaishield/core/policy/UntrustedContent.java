package org.hat.genaishield.core.policy;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Frames retrieved text between markers carrying a random value.
 * A document cannot know that value in advance, so it cannot close the frame itself.
 */
public final class UntrustedContent {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String OPEN = "<<<UNTRUSTED ";
    private static final String CLOSE = "<<<END_UNTRUSTED ";

    private UntrustedContent() {
    }

    public static String newNonce() {
        byte[] b = new byte[16];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    public static String frame(String nonce, String text) {
        String body = TextNormalizer.removeInvisible(text).replace("<<<", "< < <");
        return OPEN + nonce + ">>>\n" + body + "\n" + CLOSE + nonce + ">>>";
    }
}
