package org.hat.genaishield.core.ports.out;

import java.util.Collection;
import java.util.Optional;

/**
 * Per-tenant canary (decoy) documents seeded into the vector store.
 *
 * <p>A canary is a document a legitimate question never needs. It carries a unique marker and reads
 * like something an attacker would want. If it comes back among the retrieved chunks, or its marker
 * surfaces in an answer, something is sweeping the corpus or exfiltrating documents through the
 * model. That is a strong signal, not a maybe.
 */
public interface CanaryRegistry {

    record Canary(String tenantId, String documentId, String marker) {
    }

    /** The canary for a tenant, if one has been registered. */
    Optional<Canary> forTenant(String tenantId);

    /** Every registered canary, across tenants. */
    Collection<Canary> all();

    /** Register a canary for a tenant, or return the existing one. */
    Canary register(String tenantId);

    /**
     * Drops the canary of a tenant, when its document could not be written. A canary that is
     * registered but absent from the corpus would never trip. True when there was one.
     */
    boolean forget(String tenantId);
}
