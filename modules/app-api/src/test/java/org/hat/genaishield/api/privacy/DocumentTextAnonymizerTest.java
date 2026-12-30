package org.hat.genaishield.api.privacy;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DocumentTextAnonymizerTest {

    private final DocumentTextAnonymizer anonymizer = new DocumentTextAnonymizer(new SensitiveDataSanitizer());

    @Test
    void masks_personal_data_and_secrets() {
        assertEquals("[EMAIL]", anonymizer.anonymize("john.doe@example.com"));
        assertEquals("Tel [PHONE] / [PHONE]", anonymizer.anonymize("Tel 06 12 34 56 78 / +33 6 12 34 56 78"));
        assertEquals("[IBAN] [IBAN]", anonymizer.anonymize("FR7630006000011234567890189 FR76 3000 6000 0112 3456 7890 189"));
        assertEquals("Card [CARD_PAN].", anonymizer.anonymize("Card 4111 1111 1111 1111."));
        assertEquals("[SECRET]", anonymizer.anonymize("mot de passe : hunter2"));
    }

    @Test
    void keeps_ordinary_figures_and_dates() {
        String text = "Turnover 1234567 euros on 2024-12-31, order 100200, 3 500 000 units.";
        assertEquals(text, anonymizer.anonymize(text));
    }

    @Test
    void a_question_never_keeps_the_end_of_a_card_number() {
        assertEquals("Card [CARD_PAN]", new SensitiveDataSanitizer().sanitizeFreeText("Card 4111 1111 1111 1111"));
    }
}
