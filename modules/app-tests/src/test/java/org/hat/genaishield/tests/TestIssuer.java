package org.hat.genaishield.tests;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;

/** Small OpenID Connect issuer on the local machine, so the application checks tokens the real way. */
final class TestIssuer {

    private static final RSAKey KEY = newKey();
    private static final RSAKey OTHER_KEY = newKey();
    private static final String URL = start();

    private TestIssuer() {
    }

    static String url() {
        return URL;
    }

    static String token(String tenant, String user, String... roles) {
        return rsa(claims(tenant, user, roles).build(), KEY);
    }

    static JWTClaimsSet.Builder claims(String tenant, String user, String... roles) {
        return new JWTClaimsSet.Builder()
                .issuer(URL).audience("genaishield-api").subject(user)
                .claim("tenant_id", tenant).claim("roles", List.of(roles))
                .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300)));
    }

    /** Was valid, ended two minutes ago: past the 60 seconds of clock tolerance. */
    static String expired(String tenant, String user) {
        Instant now = Instant.now();
        return sign(claims(tenant, user, "USER")
                .issueTime(Date.from(now.minusSeconds(420))).expirationTime(Date.from(now.minusSeconds(120))).build());
    }

    static String sign(JWTClaimsSet claims) {
        return rsa(claims, KEY);
    }

    /** Right key name, wrong key. */
    static String signWithOtherKey(JWTClaimsSet claims) {
        return rsa(claims, new RSAKey.Builder(OTHER_KEY).keyID(KEY.getKeyID()).build());
    }

    static String unsigned(JWTClaimsSet claims) {
        return new PlainJWT(claims).serialize();
    }

    /** Classic confusion: the public key, known to all, used as a shared secret. */
    static String signWithPublicKeyAsSecret(JWTClaimsSet claims) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(KEY.getKeyID()).build(), claims);
            jwt.sign(new MACSigner(KEY.toRSAPublicKey().getEncoded()));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String rsa(JWTClaimsSet claims, RSAKey key) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static RSAKey newKey() {
        try {
            return new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String start() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            String url = "http://localhost:" + server.getAddress().getPort();
            serve(server, "/.well-known/openid-configuration", "{\"issuer\":\"" + url + "\",\"jwks_uri\":\"" + url + "/jwks\"}");
            serve(server, "/jwks", new JWKSet(KEY.toPublicJWK()).toString());
            server.start();
            return url;
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void serve(HttpServer server, String path, String json) {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        server.createContext(path, x -> {
            x.getResponseHeaders().set("Content-Type", "application/json");
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
    }
}
