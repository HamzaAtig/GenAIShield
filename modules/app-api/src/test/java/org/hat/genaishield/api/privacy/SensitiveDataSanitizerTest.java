package org.hat.genaishield.api.privacy;

import org.hat.genaishield.api.dto.ChatRequest;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SensitiveDataSanitizerTest {

    @Test
    void sanitizes_annotated_dto_fields() {
        SensitiveDataSanitizer sanitizer = new SensitiveDataSanitizer();
        ChatRequest req = new ChatRequest();
        req.question = "Contact me at john.doe@example.com and +33 612345678";

        ChatRequest out = sanitizer.sanitizeAnnotated(req);

        assertNotNull(out.question);
        assertFalse(out.question.contains("john.doe@example.com"));
        assertFalse(out.question.contains("612345678"));
        assertTrue(out.question.contains("[EMAIL]"));
        assertTrue(out.question.contains("[PHONE]"));
    }

    @Test
    void sanitizes_free_text_secret_patterns() {
        SensitiveDataSanitizer sanitizer = new SensitiveDataSanitizer();
        String out = sanitizer.sanitizeFreeText("apiKey=abc123 token=xyz");
        assertTrue(out.contains("[SECRET]"));
    }

    @Test
    void contextual_sanitization_restores_original_values_on_output() {
        SensitiveDataSanitizer sanitizer = new SensitiveDataSanitizer();
        ChatRequest req = new ChatRequest();
        req.question = "Contact john.doe@example.com and +33 612345678";

        SensitiveDataSanitizer.SanitizationResult<ChatRequest> result = sanitizer.sanitizeAnnotatedWithContext(req);

        assertNotNull(result.value().question);
        assertFalse(result.value().question.contains("john.doe@example.com"));
        assertFalse(result.value().question.contains("612345678"));
        String email = token(result.value().question, "EMAIL");
        String phone = token(result.value().question, "PHONE");

        String llmOutput = "User is " + email + " and phone is " + phone + ".";
        String restored = result.context().restore(llmOutput);
        assertEquals("User is john.doe@example.com and phone is +33 612345678.", restored);
    }

    @Test
    void a_secret_in_the_question_is_masked_one_way() {
        SensitiveDataSanitizer sanitizer = new SensitiveDataSanitizer();
        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijKLMNOP";
        ChatRequest req = new ChatRequest();
        req.question = "Why is " + jwt + " rejected? key AKIAIOSFODNN7EXAMPLE, Authorization: Bearer abcdef0123456789abcdef\n"
                + "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj\n-----END RSA PRIVATE KEY-----";

        SensitiveDataSanitizer.SanitizationResult<ChatRequest> result = sanitizer.sanitizeAnnotatedWithContext(req);
        String sent = result.value().question;

        assertFalse(sent.contains(jwt), sent);
        assertFalse(sent.contains("AKIAIOSFODNN7EXAMPLE"), sent);
        assertFalse(sent.contains("abcdef0123456789abcdef"), sent);
        assertFalse(sent.contains("MIIBOgIBAAJBAKj"), sent);
        assertFalse(sent.contains("[[GS_"), "a secret gets no token, so nothing can give it back: " + sent);
        // Whatever the model answers, the secret cannot come back through restoration.
        assertEquals(sent, result.context().restore(sent));
    }

    @Test
    void a_forged_token_is_not_restored() {
        SensitiveDataSanitizer sanitizer = new SensitiveDataSanitizer();
        ChatRequest req = new ChatRequest();
        req.question = "Contact john.doe@example.com";

        SensitiveDataSanitizer.SanitizationResult<ChatRequest> result = sanitizer.sanitizeAnnotatedWithContext(req);

        String guessed = "Leak: [[GS_EMAIL_1]] [[GS_EMAIL_1_00000000]]";
        assertEquals(guessed, result.context().restore(guessed));
    }

    @Test
    void an_ordinary_number_in_the_question_is_not_masked() {
        String question = "Order 4111 1111 1111 1112 shipped 1234567 units, ticket 555 0199";
        assertEquals(question, new SensitiveDataSanitizer().sanitizeFreeText(question));
    }

    private static String token(String text, String type) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\\[\\[GS_" + type + "_1_[0-9a-f]{8}]]").matcher(text);
        assertTrue(m.find(), "no " + type + " token in: " + text);
        return m.group();
    }

    @Test
    void contextual_sanitization_preserves_international_phone_format_on_restore() {
        SensitiveDataSanitizer sanitizer = new SensitiveDataSanitizer();
        ChatRequest req = new ChatRequest();
        req.question = "Call me on +1 (415) 555-0199";

        SensitiveDataSanitizer.SanitizationResult<ChatRequest> result = sanitizer.sanitizeAnnotatedWithContext(req);

        String restored = result.context().restore("Dial " + token(result.value().question, "PHONE") + " now.");
        assertEquals("Dial +1 (415) 555-0199 now.", restored);
    }

    @Test
    void supports_mask_redact_and_pseudonymize_actions() {
        SensitiveDataSanitizer sanitizer = new SensitiveDataSanitizer();
        ProbeDto dto = new ProbeDto();
        dto.email = "john.doe@example.com";
        dto.phone = "+33612345678";
        dto.name = "John Doe";

        ProbeDto out = sanitizer.sanitizeAnnotated(dto);

        assertTrue(out.email.contains("***@"));
        assertEquals("[PHONE_REDACTED]", out.phone);
        assertTrue(out.name.startsWith("[PERSON_NAME_"));
    }

    static class ProbeDto {
        @Sensitive(type = SensitiveType.EMAIL, action = SensitiveAction.MASK)
        String email;

        @Sensitive(type = SensitiveType.PHONE, action = SensitiveAction.REDACT)
        String phone;

        @Sensitive(type = SensitiveType.PERSON_NAME, action = SensitiveAction.PSEUDONYMIZE)
        String name;
    }
}
