package org.hat.genaishield.api.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Refuses to start when the service is reachable from another machine with the settings of a
 * development machine.
 *
 * <p>The defaults are made for a loopback address: an issuer over plain http and a database
 * password that is written in this repository. They are harmless while nothing listens outside
 * the machine. Once the address is not loopback, they are not, so the start stops and says why.
 */
@Component
public class DeploymentGuard {

    private static final Logger LOG = LoggerFactory.getLogger(DeploymentGuard.class);

    /** The database password shipped for local tests. Public, so never acceptable when exposed. */
    static final String DEV_DB_PASSWORD = "genaishield";

    public DeploymentGuard(
            @Value("${server.address:}") String address,
            @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri:}") String issuer,
            @Value("${spring.datasource.password:}") String dbPassword,
            @Value("${genaishield.deployment.allow-insecure-issuer:false}") boolean allowInsecureIssuer) {
        List<String> problems = problems(address, issuer, dbPassword, allowInsecureIssuer);
        if (!problems.isEmpty()) {
            throw new IllegalStateException(
                    "Refusing to start on " + (address == null || address.isBlank() ? "every interface" : address)
                            + " with development settings: " + String.join("; ", problems));
        }
        if (!isLoopback(address) && allowInsecureIssuer) {
            LOG.warn("Listening on {} with an issuer that is not https. Tokens and signing keys travel in clear.", address);
        }
    }

    /** What makes this configuration unsafe to expose. Empty on a loopback address. */
    static List<String> problems(String address, String issuer, String dbPassword, boolean allowInsecureIssuer) {
        List<String> problems = new ArrayList<>();
        if (isLoopback(address)) {
            return problems;
        }
        String iss = issuer == null ? "" : issuer.trim().toLowerCase(Locale.ROOT);
        if (!iss.startsWith("https://") && !allowInsecureIssuer) {
            problems.add("the token issuer is not https (set AUTH_ISSUER_URI, or "
                    + "GENAISHIELD_ALLOW_INSECURE_ISSUER=true on an isolated network)");
        }
        if (dbPassword == null || dbPassword.isBlank() || DEV_DB_PASSWORD.equals(dbPassword)) {
            problems.add("the database password is the development default (set GENAISHIELD_DB_PASSWORD)");
        }
        return problems;
    }

    /** An empty address means every interface, so it is not loopback. */
    static boolean isLoopback(String address) {
        if (address == null || address.isBlank()) {
            return false;
        }
        String a = address.trim().toLowerCase(Locale.ROOT);
        return a.equals("localhost") || a.equals("::1") || a.equals("[::1]") || a.startsWith("127.");
    }
}
