package org.hat.genaishield.api.security;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.domain.SafeIdentifier;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * TEST MODE ONLY. The identity comes from request headers and nothing proves it:
 * any caller can claim any tenant, user or role. Replace this class with a resolver
 * based on a verified token before exposing the API outside the local machine.
 */
public final class HeaderActorResolver {

    private HeaderActorResolver() {
    }

    public static ActorContext resolve(String tenantId, String userId, String rolesCsv) {
        Set<String> roles = Arrays.stream(rolesCsv.split(","))
                .map(String::trim)
                .filter(r -> !r.isEmpty())
                .map(r -> SafeIdentifier.require(r, "roles"))
                .collect(Collectors.toCollection(LinkedHashSet::new));
        return new ActorContext(new Identity(userId, tenantId), roles);
    }
}
