package org.hat.genaishield.core.policy;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Ingest-time defence. The chat path checks retrieved chunks at query time, but a poisoned
 * document can sit in the store for a long while before it is read. This inspector scans a
 * document as it arrives and names the poisoning channels it carries, so the ingest service
 * can flag it, or reject it, before it is ever embedded.
 *
 * <p>It reuses the same detectors as the chat policy, so a payload caught at query time is
 * also caught at ingest. It runs on the raw text, before anonymisation and before invisible
 * characters are stripped, so hidden-character tricks are visible here.
 */
public final class DocumentPoisonInspector {

    private DocumentPoisonInspector() {
    }

    /** Poisoning categories found in the document, in detection order; empty when the document is clean. */
    public static Set<String> inspect(String text) {
        Set<String> found = new LinkedHashSet<>();
        if (text == null || text.isBlank()) {
            return found;
        }
        if (PromptInjectionRule.hasMarkers(text)) {
            found.add("injection");
        }
        if (JailbreakRule.hasPersonaMarkers(text)) {
            found.add("jailbreak");
        }
        if (EncodedPayloadRule.hidesInstruction(text)) {
            found.add("encoded-instruction");
        }
        if (UrlExfiltrationRule.hasExfilChannel(text)) {
            found.add("exfiltration");
        }
        if (TextNormalizer.hasInvisible(text)) {
            found.add("hidden-characters");
        }
        return found;
    }

    public static boolean isPoisoned(String text) {
        return !inspect(text).isEmpty();
    }
}
