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

    @Test
    void redacts_vendor_api_keys() {
        String text = "openai sk-proj-abcdefghijklmnopqrstuvwx github ghp_abcdefghijklmnopqrstuvwxyz0123456789 "
                + "slack xoxb-123456789012-abcdefghijkl google AIzaSyA1234567890abcdefghijklmnopqrstuvw "
                + "stripe sk_live_abcdefghijklmnop1234";
        var r = SensitiveDataRedactor.redact(text);
        assertFalse(r.text().contains("abcdefghijklmnop"), r.text());
        assertFalse(r.text().contains("123456789012"), r.text());
        assertTrue(r.categories().contains("api-key"));
    }

    @Test
    void redacts_credentials_in_a_url_and_in_an_authorization_header() {
        var r = SensitiveDataRedactor.redact(
                "db postgres://admin:s3cr3tPw@db.internal:5432/app and Authorization: Basic dXNlcjpwYXNz");
        assertFalse(r.text().contains("s3cr3tPw"), r.text());
        assertFalse(r.text().contains("dXNlcjpwYXNz"), r.text());
        assertTrue(r.text().contains("postgres://[REDACTED]@db.internal:5432/app"), r.text());
        assertTrue(r.categories().contains("url-credential"));
        assertTrue(r.categories().contains("auth-header"));
    }

    @Test
    void redacts_quoted_prefixed_and_bold_credentials() {
        var json = SensitiveDataRedactor.redact("{\"password\": \"hunter2\", \"user\": \"bob\"}");
        assertFalse(json.text().contains("hunter2"), json.text());
        assertTrue(json.text().contains("bob"), json.text());

        var aws = SensitiveDataRedactor.redact("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY");
        assertFalse(aws.text().contains("wJalrXUtnFEMI"), aws.text());

        var bold = SensitiveDataRedactor.redact("**Password:** hunter2 and **db_password**: s3same");
        assertFalse(bold.text().contains("hunter2"), bold.text());
        assertFalse(bold.text().contains("s3same"), bold.text());
    }

    @Test
    void redacts_a_truncated_private_key() {
        var r = SensitiveDataRedactor.redact("key:\n-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqh\nAbCdEf");
        assertTrue(r.text().contains("[PRIVATE_KEY]"));
        assertFalse(r.text().contains("MIIBVQIBADANBgkqh"), r.text());
        assertFalse(r.text().contains("AbCdEf"), r.text());
    }

    @Test
    void redacts_a_lower_case_iban_only_when_its_checksum_holds() {
        var good = SensitiveDataRedactor.redact("pay to gb82 west 1234 5698 7654 32 from the main account");
        assertFalse(good.text().contains("5698"), good.text());
        assertTrue(good.text().endsWith("from the main account"), good.text());
        assertTrue(good.categories().contains("iban"));

        String prose = "at12 some word that only looks like one";
        assertEquals(prose, SensitiveDataRedactor.redactText(prose));
    }

    @Test
    void redacts_national_ids_and_a_passport_number() {
        var r = SensitiveDataRedactor.redact("NIR 1 85 05 78 006 084 91, SSN 123-45-6789, passport number: 12AB34567");
        assertFalse(r.text().contains("006 084"), r.text());
        assertFalse(r.text().contains("123-45-6789"), r.text());
        assertFalse(r.text().contains("12AB34567"), r.text());
        assertTrue(r.categories().contains("national-id"));
        assertTrue(r.categories().contains("passport"));

        // The key does not match: an ordinary fifteen-digit reference is kept.
        String ref = "ref 1 85 05 78 116 184 22";
        assertEquals(ref, SensitiveDataRedactor.redactText(ref));
    }

    @Test
    void the_caller_can_choose_what_replaces_personal_data_but_not_secrets() {
        var r = SensitiveDataRedactor.redact("mail a@b.example key AKIAIOSFODNN7EXAMPLE",
                (category, matched) -> "<" + category + ">");
        assertEquals("mail <email> key [AWS_KEY]", r.text());
    }

    @Test
    void leaves_look_alike_prose_untouched() {
        String s = "A basic understanding of the tokenizer: fast. The task-oriented desk-management guide, "
                + "passport renewal takes 6 weeks, order 123456-78.";
        assertEquals(s, SensitiveDataRedactor.redactText(s));
    }
}
