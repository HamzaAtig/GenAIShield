package org.hat.genaishield.api.privacy;

import org.hat.genaishield.core.policy.SensitiveDataRedactor;
import org.springframework.stereotype.Component;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;

@Component
public class SensitiveDataSanitizer {

    public record SanitizationResult<T>(T value, AnonymizationContext context) {}

    public <T> T sanitizeAnnotated(T target) {
        return sanitizeAnnotated(target, null);
    }

    public <T> SanitizationResult<T> sanitizeAnnotatedWithContext(T target) {
        AnonymizationContext context = new AnonymizationContext();
        T sanitized = sanitizeAnnotated(target, context);
        return new SanitizationResult<>(sanitized, context);
    }

    private <T> T sanitizeAnnotated(T target, AnonymizationContext context) {
        if (target == null) return null;
        for (Field f : target.getClass().getDeclaredFields()) {
            Sensitive meta = f.getAnnotation(Sensitive.class);
            if (meta == null || f.getType() != String.class) continue;
            f.setAccessible(true);
            try {
                String value = (String) f.get(target);
                if (value == null || value.isBlank()) continue;
                f.set(target, sanitizeValue(value, meta.type(), meta.action(), context));
            } catch (IllegalAccessException e) {
                throw new IllegalStateException("Failed to sanitize field: " + f.getName(), e);
            }
        }
        return target;
    }

    public Map<String, String> sanitizeAttributes(Map<String, String> attrs) {
        if (attrs == null || attrs.isEmpty()) return Map.of();
        Map<String, String> out = new HashMap<>();
        attrs.forEach((k, v) -> out.put(k, sanitizeFreeText(v)));
        return out;
    }

    public String sanitizeFreeText(String text) {
        return sanitizeFreeText(text, null);
    }

    /**
     * Free text from the caller: the question and the request attributes. It goes through the same
     * core engine as documents and answers. Secrets are masked one way. With a context, personal
     * data becomes a token that the answer path gives back to the caller; without one it becomes a
     * fixed label.
     */
    public String sanitizeFreeText(String text, AnonymizationContext context) {
        if (text == null || text.isBlank()) return text;
        if (context == null) {
            return SensitiveDataRedactor.redactText(text);
        }
        return SensitiveDataRedactor.redact(text,
                (category, matched) -> context.register(typeOf(category), matched)).text();
    }

    private static SensitiveType typeOf(String category) {
        return switch (category) {
            case "email" -> SensitiveType.EMAIL;
            case "iban" -> SensitiveType.IBAN;
            case "card" -> SensitiveType.CARD_PAN;
            case "phone" -> SensitiveType.PHONE;
            default -> SensitiveType.NATIONAL_ID;
        };
    }

    /** Stored documents use the same engine, one way. */
    public String sanitizeDocument(String text) {
        if (text == null || text.isBlank()) return text;
        return SensitiveDataRedactor.redactText(text);
    }

    private String sanitizeValue(String value, SensitiveType type, SensitiveAction action, AnonymizationContext context) {
        if (type == SensitiveType.FREE_TEXT) {
            return sanitizeFreeText(value, context);
        }
        return switch (action) {
            case REDACT -> "[" + type.name() + "_REDACTED]";
            case MASK -> maskValue(value, type);
            case PSEUDONYMIZE -> pseudonym(type, value);
        };
    }

    private static String maskValue(String value, SensitiveType type) {
        return switch (type) {
            case EMAIL -> value.replaceAll("(^.).*(@.*$)", "$1***$2");
            case PHONE -> value.replaceAll("\\d(?=\\d{2})", "*");
            case IBAN, CARD_PAN, API_KEY, NATIONAL_ID, PERSON_NAME, FREE_TEXT ->
                    value.length() <= 4 ? "****" : value.substring(0, 2) + "***" + value.substring(value.length() - 2);
        };
    }

    private static String pseudonym(SensitiveType type, String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                sb.append(String.format("%02x", digest[i]));
            }
            return "[" + type.name() + "_" + sb + "]";
        } catch (Exception e) {
            return "[" + type.name() + "_PSEUDO]";
        }
    }
}
