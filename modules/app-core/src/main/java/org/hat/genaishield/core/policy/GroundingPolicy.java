package org.hat.genaishield.core.policy;

/**
 * How strictly the chat answer must be grounded in the retrieved context.
 *
 * <ul>
 *   <li>OFF: do not check.</li>
 *   <li>FLAG: check and record, but never change the answer. The default.</li>
 *   <li>ENFORCE: an answer below the coverage floor is withheld and replaced by a safe message.</li>
 * </ul>
 */
public record GroundingPolicy(Mode mode, double minCoverage) {

    public enum Mode {OFF, FLAG, ENFORCE}

    public GroundingPolicy {
        if (mode == null) {
            mode = Mode.FLAG;
        }
        if (minCoverage < 0 || minCoverage > 1) {
            minCoverage = 0.3;
        }
    }

    public static GroundingPolicy defaults() {
        return new GroundingPolicy(Mode.FLAG, 0.3);
    }
}
