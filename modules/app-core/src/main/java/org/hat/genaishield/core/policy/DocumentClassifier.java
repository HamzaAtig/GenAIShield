package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.Classification;

import java.util.Set;

/**
 * Classifies a document from what it contains, so the store does not depend on the uploader's word.
 *
 * <p>It reuses the DLP detectors. Secrets (keys, tokens, credentials) make it RESTRICTED. A strong
 * financial identifier, or two or more kinds of personal data, make it CONFIDENTIAL. A single kind
 * makes it INTERNAL. Nothing detected leaves it PUBLIC. The caller's own level is never lowered by
 * this, only raised, so a document cannot be under-classified on arrival.
 */
public final class DocumentClassifier {

    private static final Set<String> SECRETS = Set.of("private-key", "jwt", "aws-key", "credential", "bearer-token");
    private static final Set<String> STRONG = Set.of("iban", "card");

    public record Result(Classification level, Set<String> categories) {
    }

    private DocumentClassifier() {
    }

    public static Result classify(String text) {
        if (text == null || text.isBlank()) {
            return new Result(Classification.PUBLIC, Set.of());
        }
        Set<String> categories = SensitiveDataRedactor.redact(text).categories();
        if (categories.stream().anyMatch(SECRETS::contains)) {
            return new Result(Classification.RESTRICTED, categories);
        }
        if (categories.stream().anyMatch(STRONG::contains) || categories.size() >= 2) {
            return new Result(Classification.CONFIDENTIAL, categories);
        }
        if (!categories.isEmpty()) {
            return new Result(Classification.INTERNAL, categories);
        }
        return new Result(Classification.PUBLIC, categories);
    }

    /** The higher of two levels: this never lowers what the caller declared. */
    public static Classification raise(Classification declared, Classification detected) {
        if (declared == null) {
            return detected;
        }
        if (detected == null) {
            return declared;
        }
        return declared.ordinal() >= detected.ordinal() ? declared : detected;
    }

    public static boolean requiresRoles(Classification level) {
        return level == Classification.CONFIDENTIAL || level == Classification.RESTRICTED;
    }
}
