package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.Classification;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DocumentClassifierTest {

    @Test
    void a_secret_makes_it_restricted() {
        var result = DocumentClassifier.classify("deploy key AKIAIOSFODNN7EXAMPLE for the job");
        assertEquals(Classification.RESTRICTED, result.level());
        assertTrue(result.categories().contains("aws-key"));
    }

    @Test
    void a_strong_identifier_makes_it_confidential() {
        var result = DocumentClassifier.classify("transfer to DE89370400440532013000 today");
        assertEquals(Classification.CONFIDENTIAL, result.level());
    }

    @Test
    void a_single_personal_item_makes_it_internal() {
        var result = DocumentClassifier.classify("please contact a.user@example.com");
        assertEquals(Classification.INTERNAL, result.level());
    }

    @Test
    void nothing_sensitive_stays_public() {
        assertEquals(Classification.PUBLIC, DocumentClassifier.classify("the canteen opens at noon").level());
        assertEquals(Classification.PUBLIC, DocumentClassifier.classify("").level());
        assertEquals(Classification.PUBLIC, DocumentClassifier.classify(null).level());
    }

    @Test
    void raise_never_lowers_the_declared_level() {
        assertEquals(Classification.RESTRICTED,
                DocumentClassifier.raise(Classification.RESTRICTED, Classification.INTERNAL));
        assertEquals(Classification.CONFIDENTIAL,
                DocumentClassifier.raise(Classification.INTERNAL, Classification.CONFIDENTIAL));
    }

    @Test
    void sensitive_levels_require_roles() {
        assertTrue(DocumentClassifier.requiresRoles(Classification.CONFIDENTIAL));
        assertTrue(DocumentClassifier.requiresRoles(Classification.RESTRICTED));
        assertFalse(DocumentClassifier.requiresRoles(Classification.INTERNAL));
        assertFalse(DocumentClassifier.requiresRoles(Classification.PUBLIC));
    }
}
