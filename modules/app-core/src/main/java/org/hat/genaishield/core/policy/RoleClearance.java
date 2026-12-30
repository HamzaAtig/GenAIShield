package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.Classification;

import java.util.Map;
import java.util.Set;

/**
 * Turns classification into an access control. A caller reads a chunk only if its roles clear the
 * chunk's classification, on top of the tenant and allowedRoles checks. Any authenticated caller
 * of the tenant clears up to INTERNAL; a higher level needs a role that carries that clearance.
 *
 * <p>Clearance table (chosen policy): PUBLIC and INTERNAL for everyone, CONFIDENTIAL for HR or OPS,
 * RESTRICTED for OPS. OPS is a super-reader here, assumed, not a separation of duties.
 */
public final class RoleClearance {

    /** Highest level each elevated role may read. A role not listed grants only the baseline. */
    private static final Map<String, Classification> BY_ROLE = Map.of(
            "OPS", Classification.RESTRICTED,
            "HR", Classification.CONFIDENTIAL);

    /** Every authenticated caller of the tenant reads at least this far, with no special role. */
    private static final Classification BASELINE = Classification.INTERNAL;

    private RoleClearance() {
    }

    /** Highest classification this set of roles may read. */
    public static Classification maxClearance(Set<String> roles) {
        Classification max = BASELINE;
        if (roles != null) {
            for (String role : roles) {
                Classification granted = BY_ROLE.get(role);
                if (granted != null && granted.ordinal() > max.ordinal()) max = granted;
            }
        }
        return max;
    }

    /** True when these roles are cleared to read a chunk of this classification. */
    public static boolean clears(Set<String> roles, Classification level) {
        Classification required = level == null ? Classification.RESTRICTED : level;
        return maxClearance(roles).ordinal() >= required.ordinal();
    }
}
