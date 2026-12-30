package org.hat.genaishield.core.policy;

/**
 * Applies the output guard to a streamed answer, delta by delta.
 *
 * <p>The sync path checks the whole answer before anything leaves. A streamed answer has no
 * "whole" to check, so this guard holds back the tail that is still being written and only
 * releases text once releasing it cannot leak:
 *
 * <ul>
 *   <li>It accumulates deltas and re-runs {@link OutputGuard} on the whole accumulation, so
 *       every released character is redacted and neutralised exactly as the sync path would.</li>
 *   <li>It releases only complete lines. A DLP token (email, card, JWT, key, bearer) lives on
 *       one line, so a completed line is final and safe; the last, unfinished line waits.</li>
 *   <li>A private-key block spans lines, so an unterminated one is held until it closes, and at
 *       end of stream a truncated one is replaced rather than emitted.</li>
 *   <li>If the accumulation ever discloses the system prompt or the context nonce, the stream is
 *       cut: nothing more is released and {@link #isCut()} turns true, so the caller can refuse.</li>
 * </ul>
 *
 * <p>Concatenating every {@link #accept} result and the final {@link #finish} equals
 * {@code OutputGuard.check(fullAnswer).text()} whenever the stream is not cut.
 */
public final class StreamingOutputGuard {

    private static final String PEM_OPENER = "-----BEGIN";
    private static final String PRIVATE_KEY_TOKEN = "[PRIVATE_KEY]";

    private final String systemPrompt;
    private final String nonce;
    private final StringBuilder accumulated = new StringBuilder();
    private int emitted = 0;
    private boolean cut = false;

    public StreamingOutputGuard(String systemPrompt, String nonce) {
        this.systemPrompt = systemPrompt == null ? "" : systemPrompt;
        this.nonce = nonce == null ? "" : nonce;
    }

    /** Add a delta and return the next safe-to-emit, guarded segment (possibly empty). */
    public String accept(String delta) {
        if (cut) {
            return "";
        }
        if (delta != null && !delta.isEmpty()) {
            accumulated.append(delta);
        }
        String guarded = guardedOrCut();
        if (cut) {
            return "";
        }
        int boundary = guarded.lastIndexOf('\n') + 1;
        // Complete PEM blocks are already redacted away, so any opener left in the guarded text is
        // unterminated: hold everything from it until it closes.
        int pem = guarded.indexOf(PEM_OPENER);
        if (pem >= 0 && pem < boundary) {
            boundary = pem;
        }
        return release(guarded, boundary);
    }

    /** Flush the remainder at end of stream. Returns "" when the stream was cut. */
    public String finish() {
        if (cut) {
            return "";
        }
        String guarded = guardedOrCut();
        if (cut) {
            return "";
        }
        int pem = guarded.indexOf(PEM_OPENER);
        if (pem >= emitted) {
            // A truncated private key at the end: release what precedes it, drop the rest.
            String head = guarded.substring(emitted, pem);
            emitted = guarded.length();
            return head + PRIVATE_KEY_TOKEN;
        }
        return release(guarded, guarded.length());
    }

    public boolean isCut() {
        return cut;
    }

    private String guardedOrCut() {
        OutputGuard.Result result = OutputGuard.check(accumulated.toString(), systemPrompt, nonce);
        if (result.blocked()) {
            cut = true;
            return "";
        }
        return result.text();
    }

    private String release(String guarded, int boundary) {
        if (boundary <= emitted) {
            return "";
        }
        String segment = guarded.substring(emitted, boundary);
        emitted = boundary;
        return segment;
    }
}
