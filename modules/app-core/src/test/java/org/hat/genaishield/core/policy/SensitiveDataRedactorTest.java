package org.hat.genaishield.core.policy;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SensitiveDataRedactorTest {

    @Test
    void redacts_email() {
        var r = SensitiveDataRedactor.redact("contact alice at alice@corp.example please");
        assertFalse(r.text().contains("alice@corp.example"));
        assertTrue(r.categories().contains("email"));
    }

    @Test
    void redacts_iban_and_phone() {
        var r = SensitiveDataRedactor.redact("IBAN FR76 3000 6000 0112 3456 7890 189 call +33 6 12 34 56 78");
        assertFalse(r.text().contains("3456 7890"));
        assertFalse(r.text().contains("12 34 56 78"));
        assertTrue(r.categories().contains("iban"));
        assertTrue(r.categories().contains("phone"));
    }

    @Test
    void redacts_luhn_valid_card_only() {
        var good = SensitiveDataRedactor.redact("card 4111 1111 1111 1111 on file");
        assertFalse(good.text().contains("4111"));
        assertTrue(good.categories().contains("card"));

        var bad = SensitiveDataRedactor.redact("ref 4111 1111 1111 1112 is an order id");
        assertTrue(bad.text().contains("4111 1111 1111 1112"));
        assertFalse(bad.categories().contains("card"));
    }

    @Test
    void redacts_secrets() {
        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijKLMNOP";
        var r = SensitiveDataRedactor.redact(
                "token " + jwt + " key AKIAIOSFODNN7EXAMPLE and api_key=TOPSECRET123 bearer abcdef0123456789abcdef");
        assertFalse(r.text().contains(jwt));
        assertFalse(r.text().contains("AKIAIOSFODNN7EXAMPLE"));
        assertFalse(r.text().contains("TOPSECRET123"));
        assertFalse(r.text().contains("abcdef0123456789abcdef"));
        assertTrue(r.categories().contains("jwt"));
        assertTrue(r.categories().contains("aws-key"));
        assertTrue(r.categories().contains("credential"));
        assertTrue(r.categories().contains("bearer-token"));
    }

    @Test
    void redacts_pem_private_key() {
        String pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj...\n-----END RSA PRIVATE KEY-----";
        var r = SensitiveDataRedactor.redact("here it is:\n" + pem);
        assertTrue(r.text().contains("[PRIVATE_KEY]"));
        assertFalse(r.text().contains("MIIBOgIBAAJBAKj"));
        assertTrue(r.categories().contains("private-key"));
    }

    @Test
    void leaves_benign_text_untouched() {
        String s = "Use List<String> here. The bearer of the card pays 10 euros [doc=1].";
        var r = SensitiveDataRedactor.redact(s);
        assertEquals(s, r.text());
        assertFalse(r.changed());
    }
}
