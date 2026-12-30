package org.hat.genaishield.core.policy;

import java.util.Collection;

/** Looks for a canary marker in text: in a retrieved chunk, or in an answer about to be returned. */
public final class CanaryGuard {

    private CanaryGuard() {
    }

    public static boolean containsCanary(String text, Collection<String> markers) {
        if (text == null || text.isEmpty() || markers == null) {
            return false;
        }
        for (String marker : markers) {
            if (marker != null && !marker.isEmpty() && text.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    public static boolean anyContainsCanary(Collection<String> texts, Collection<String> markers) {
        if (texts == null) {
            return false;
        }
        for (String text : texts) {
            if (containsCanary(text, markers)) {
                return true;
            }
        }
        return false;
    }
}
