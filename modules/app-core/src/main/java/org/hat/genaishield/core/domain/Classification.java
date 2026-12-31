package org.hat.genaishield.core.domain;

public enum Classification {
    PUBLIC,
    INTERNAL,
    CONFIDENTIAL,
    RESTRICTED;

    /** The level a caller named. An unknown one is refused with a message that names no class. */
    public static Classification from(String raw) {
        if (raw == null || raw.isBlank()) throw new IllegalArgumentException("classification is required");
        try {
            return valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Unknown classification. Use PUBLIC, INTERNAL, CONFIDENTIAL or RESTRICTED.");
        }
    }
}
