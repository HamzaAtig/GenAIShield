package org.hat.genaishield.core.domain;

import java.util.Locale;

public enum AiProviderId {
    MISTRAL,
    OLLAMA;

    public static AiProviderId from(String raw) {
        if (raw == null || raw.isBlank()) throw new IllegalArgumentException("provider id is required");
        try {
            return AiProviderId.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            // The message of valueOf names this class in full: it would end up in the answer.
            throw new IllegalArgumentException("Unknown provider. Use MISTRAL or OLLAMA.");
        }
    }
}
