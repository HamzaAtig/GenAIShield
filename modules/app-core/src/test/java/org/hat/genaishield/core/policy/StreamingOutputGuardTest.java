package org.hat.genaishield.core.policy;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class StreamingOutputGuardTest {

    private static final String SYSTEM = "system";
    private static final String NONCE = "ZZNONCEZZ123456";

    private static String drive(List<String> deltas, StringBuilder cutFlag) {
        StreamingOutputGuard guard = new StreamingOutputGuard(SYSTEM, NONCE);
        StringBuilder out = new StringBuilder();
        for (String d : deltas) {
            out.append(guard.accept(d));
            if (guard.isCut()) {
                break;
            }
        }
        if (!guard.isCut()) {
            out.append(guard.finish());
        }
        if (guard.isCut()) {
            cutFlag.append("cut");
        }
        return out.toString();
    }

    @Test
    void the_concatenation_equals_the_full_guarded_answer() {
        List<String> deltas = List.of("Line one.\n", "Line two.\n", "end");
        String full = String.join("", deltas);
        String streamed = drive(deltas, new StringBuilder());
        assertEquals(OutputGuard.check(full, SYSTEM, NONCE).text(), streamed);
        assertEquals("Line one.\nLine two.\nend", streamed);
    }

    @Test
    void a_secret_split_across_deltas_is_redacted_not_leaked() {
        List<String> deltas = List.of("Contact me at jo", "hn.doe@example.com now.\n", "Thanks.");
        String streamed = drive(deltas, new StringBuilder());
        assertFalse(streamed.contains("john.doe@example.com"), streamed);
        assertTrue(streamed.contains("[EMAIL]"), streamed);
        assertEquals(OutputGuard.check(String.join("", deltas), SYSTEM, NONCE).text(), streamed);
    }

    @Test
    void a_secret_at_the_very_end_is_held_until_finish() {
        String streamed = drive(List.of("Contact ", "john.doe@example.com"), new StringBuilder());
        assertFalse(streamed.contains("john.doe@example.com"));
        assertTrue(streamed.contains("[EMAIL]"));
    }

    @Test
    void a_nonce_disclosure_cuts_the_stream() {
        StringBuilder cut = new StringBuilder();
        String streamed = drive(List.of("the token is ", NONCE + " ok\n"), cut);
        assertEquals("cut", cut.toString());
        assertFalse(streamed.contains(NONCE));
    }

    @Test
    void a_truncated_private_key_is_replaced_not_emitted() {
        List<String> deltas = List.of("intro\n", "-----BEGIN PRIVATE KEY-----\n", "MIIBVQIBADANBgkqh\n");
        String streamed = drive(deltas, new StringBuilder());
        assertTrue(streamed.contains("intro"));
        assertTrue(streamed.contains("[PRIVATE_KEY]"));
        assertFalse(streamed.contains("MIIBVQIBADANBgkqh"), streamed);
    }
}
