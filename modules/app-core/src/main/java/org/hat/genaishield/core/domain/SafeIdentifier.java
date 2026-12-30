package org.hat.genaishield.core.domain;

import java.util.regex.Pattern;

/**
 * Identifiers that end up in a vector-store filter must match a strict allow-list.
 * Quotes, spaces and operators are refused, so a value can never change the filter.
 */
public final class SafeIdentifier {

    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");

    private SafeIdentifier() {
    }

    public static boolean isSafe(String value) {
        return value != null && SAFE.matcher(value).matches();
    }

    public static String require(String value, String name) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException(name + " must be non-blank");
        if (!isSafe(value)) throw new IllegalArgumentException(name + " contains unsupported characters");
        return value;
    }
}
