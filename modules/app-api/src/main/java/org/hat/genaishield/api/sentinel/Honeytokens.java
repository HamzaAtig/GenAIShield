package org.hat.genaishield.api.sentinel;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fake admin keys that open nothing. Each caller gets its own, always the same one,
 * so a key seen later from another address still names the caller that stole it.
 */
public final class Honeytokens {

    private static final String PREFIX = "gs_live_";
    private static final int PART = 16;
    private static final Pattern FORMAT = Pattern.compile(PREFIX + "([0-9a-f]{16})([0-9a-f]{16})");

    private final byte[] secret;

    /** Without a configured secret, keys issued before a restart are no longer recognized. */
    public Honeytokens(String configuredSecret) {
        if (configuredSecret == null || configuredSecret.isBlank()) {
            this.secret = new byte[32];
            new SecureRandom().nextBytes(this.secret);
        } else {
            this.secret = configuredSecret.getBytes(StandardCharsets.UTF_8);
        }
    }

    public String issueFor(String caller) {
        String id = idOf(caller);
        return PREFIX + id + sign("check:" + id);
    }

    /** Public part of the key: safe to log, links the theft and the use. */
    public String idOf(String caller) {
        return sign("caller:" + caller);
    }

    public Optional<String> findIn(String text) {
        if (text == null || !text.contains(PREFIX)) return Optional.empty();
        Matcher m = FORMAT.matcher(text);
        while (m.find()) {
            byte[] expected = sign("check:" + m.group(1)).getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, m.group(2).getBytes(StandardCharsets.US_ASCII))) {
                return Optional.of(m.group(1));
            }
        }
        return Optional.empty();
    }

    private String sign(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8))).substring(0, PART);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
