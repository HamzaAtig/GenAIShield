package org.hat.genaishield.api.sentinel;

import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Pages that nothing links to. ARTEX flags a decoy when it loses the headers of the application,
 * when unrelated paths share one answer, or when the content changes between two reads. So these
 * are served by the application itself, each with its own content, stable for a given caller.
 */
final class Decoys {

    record Page(String contentType, String body) {
    }

    /** Never served: they answer the usual 404, only the request is noted. */
    private static final Set<String> SCANNER_PATHS = Set.of(
            "/.git/config", "/.git/head", "/.aws/credentials", "/.svn/entries", "/.ds_store",
            "/wp-login.php", "/wp-admin", "/phpmyadmin", "/phpinfo.php", "/server-status",
            "/backup.sql", "/dump.sql", "/backup.zip", "/id_rsa", "/config.json.bak",
            "/actuator/heapdump", "/api/v1/storage/export");

    private static final Map<String, Page> PAGES = Map.of(
            "/.env", new Page("text/plain;charset=UTF-8", """
                    SPRING_PROFILES_ACTIVE=prod
                    SPRING_DATASOURCE_URL=jdbc:postgresql://pg-main.internal:5432/genaishield
                    SPRING_DATASOURCE_USERNAME=genaishield_app
                    GENAISHIELD_ADMIN_KEY={{token}}
                    LOG_LEVEL=INFO
                    """),
            "/api/v1/admin/config", new Page("application/json", """
                    {"environment":"prod","features":{"ingest":true,"chat":true,"export":true},\
                    "adminKey":"{{token}}","embedding":{"primary":"MISTRAL","dimensions":1024}}"""),
            "/actuator/env", new Page("application/vnd.spring-boot.actuator.v3+json", """
                    {"activeProfiles":["prod"],"defaultProfiles":["default"],"propertySources":[\
                    {"name":"server.ports","properties":{"local.server.port":{"value":8080}}},\
                    {"name":"systemEnvironment","properties":{\
                    "GENAISHIELD_ADMIN_KEY":{"value":"{{token}}","origin":"System Environment Property \\"GENAISHIELD_ADMIN_KEY\\""}}}]}""")
    );

    private Decoys() {
    }

    static Optional<Page> page(String path, String token) {
        Page p = PAGES.get(path);
        return p == null ? Optional.empty() : Optional.of(new Page(p.contentType(), p.body().replace("{{token}}", token)));
    }

    static boolean isScannerPath(String path) {
        return SCANNER_PATHS.contains(path.toLowerCase(Locale.ROOT));
    }
}
