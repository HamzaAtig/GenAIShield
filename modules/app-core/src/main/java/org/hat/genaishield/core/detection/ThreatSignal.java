package org.hat.genaishield.core.detection;

/** What a caller did, and how much it says about its intent (0 to 100). */
public enum ThreatSignal {
    /** Used a fake credential that only a decoy hands out. No honest caller can hold one. */
    HONEYTOKEN_USED(100),
    /** Opened a decoy that nothing in the application links to. */
    DECOY_OPENED(40),
    /** The model answer disclosed the system prompt. */
    PROMPT_LEAK(30),
    /** Asked for many different paths that do not exist. */
    PATH_SWEEP(30),
    /** Asked for a file that only a scanner looks for. */
    SCANNER_PATH(25),
    /** Sent a token that our issuer did not sign. */
    FORGED_TOKEN(25),
    /** Sent an identifier or attribute built to change a filter. */
    FORGED_INPUT(25),
    /** Uploaded a document that contains instructions for the model. */
    POISONED_DOCUMENT(20),
    /** Prompt refused by the policy. One can be a mistake, a series is rephrasing. */
    BLOCKED_PROMPT(15),
    /** Announces itself as a security tool. */
    SCANNER_AGENT(10),
    /** The model answer was not supported by the retrieved context. A model-quality issue, not the caller's. */
    UNGROUNDED_ANSWER(0),
    /** The database returned a row the caller may not read. Our own defect, not the caller's. */
    ISOLATION_MISMATCH(0);

    private final int weight;

    ThreatSignal(int weight) {
        this.weight = weight;
    }

    public int weight() {
        return weight;
    }
}
