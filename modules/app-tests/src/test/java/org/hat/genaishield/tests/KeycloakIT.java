package org.hat.genaishield.tests;

import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.*;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.util.LinkedMultiValueMap;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Real login, refresh and logout, with the realm file that docker-compose uses. */
@Testcontainers
@SpringBootTest(
        classes = {ApiE2EIT.TestApp.class, ApiE2EIT.TestProvidersConfig.class},
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.autoconfigure.exclude=" +
                "org.springframework.ai.model.mistralai.autoconfigure.MistralAiChatAutoConfiguration," +
                "org.springframework.ai.model.mistralai.autoconfigure.MistralAiEmbeddingAutoConfiguration," +
                "org.springframework.ai.model.mistralai.autoconfigure.MistralAiModerationAutoConfiguration," +
                "org.springframework.ai.model.ollama.autoconfigure.OllamaChatAutoConfiguration," +
                "org.springframework.ai.model.ollama.autoconfigure.OllamaEmbeddingAutoConfiguration"
)
class KeycloakIT {

    @Container
    static PostgreSQLContainer<?> pg = new PostgreSQLContainer<>("pgvector/pgvector:pg16");

    @Container
    static GenericContainer<?> keycloak = new GenericContainer<>("quay.io/keycloak/keycloak:26.8.4")
            .withCommand("start-dev", "--import-realm")
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("../../docker/keycloak/genaishield-realm.json").toAbsolutePath().normalize()),
                    "/opt/keycloak/data/import/genaishield-realm.json")
            .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "test-admin")
            .withExposedPorts(8080)
            // Like docker-compose. On all interfaces, Docker Desktop can show a public source address,
            // and Keycloak then refuses plain http.
            .withCreateContainerCmdModifier(cmd -> cmd.getHostConfig().withPortBindings(
                    new PortBinding(Ports.Binding.bindIp("127.0.0.1"), ExposedPort.tcp(8080))))
            .waitingFor(Wait.forHttp("/realms/genaishield").forPort(8080).withStartupTimeout(Duration.ofMinutes(3)));

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", pg::getJdbcUrl);
        r.add("spring.datasource.username", pg::getUsername);
        r.add("spring.datasource.password", pg::getPassword);
        r.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", KeycloakIT::issuer);
    }

    private static String issuer() {
        return "http://localhost:" + keycloak.getMappedPort(8080) + "/realms/genaishield";
    }

    @Autowired
    private TestRestTemplate rest;

    @Test
    void login_gives_a_short_token_with_tenant_and_roles() {
        Map<?, ?> session = login("hana");
        assertEquals(300, session.get("expires_in"));
        assertEquals(200, chat(session.get("access_token")));
        String claims = new String(Base64.getUrlDecoder().decode(((String) session.get("access_token")).split("\\.")[1]));
        assertTrue(claims.contains("\"tenant_id\":\"tenant-a\"") && claims.contains("\"HR\""), claims);
    }

    @Test
    void refresh_works_once_then_the_old_refresh_token_is_dead() {
        Map<?, ?> first = login("alice");
        ResponseEntity<Map> second = refresh(first.get("refresh_token"));
        assertEquals(200, second.getStatusCode().value());
        assertEquals(200, chat(second.getBody().get("access_token")));
        assertEquals(400, refresh(first.get("refresh_token")).getStatusCode().value());
    }

    @Test
    void no_refresh_after_logout() {
        Map<?, ?> session = login("bob");
        assertEquals(204, form("logout", Map.of("refresh_token", (String) session.get("refresh_token"))).getStatusCode().value());
        assertEquals(400, refresh(session.get("refresh_token")).getStatusCode().value());
    }

    @Test
    void a_refresh_token_is_not_an_access_token() {
        assertEquals(401, chat(login("alice").get("refresh_token")));
    }

    @Test
    void wrong_password_and_offline_tokens_are_refused() {
        var wrong = form("token", Map.of("grant_type", "password", "username", "alice", "password", "nope"));
        assertEquals("invalid_grant", wrong.getBody().get("error"));
        var offline = form("token", Map.of("grant_type", "password", "username", "alice", "password", "local-only-alice",
                "scope", "offline_access"));
        assertEquals("invalid_scope", offline.getBody().get("error"));
    }

    @Test
    void a_user_cannot_edit_its_own_tenant() {
        LinkedMultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        Map.of("grant_type", "password", "client_id", "admin-cli", "username", "admin", "password", "test-admin").forEach(body::add);
        String base = "http://localhost:" + keycloak.getMappedPort(8080);
        Map<?, ?> admin = new TestRestTemplate().postForObject(base + "/realms/master/protocol/openid-connect/token", body, Map.class);
        HttpHeaders h = new HttpHeaders();
        h.setBearerAuth((String) admin.get("access_token"));
        Map<?, ?> profile = new TestRestTemplate().exchange(base + "/admin/realms/genaishield/users/profile", HttpMethod.GET,
                new HttpEntity<>(h), Map.class).getBody();
        Map<?, ?> tenant = ((List<Map<?, ?>>) profile.get("attributes")).stream()
                .filter(x -> "tenant_id".equals(x.get("name"))).findFirst().orElseThrow();
        assertEquals(List.of("admin"), ((Map<?, ?>) tenant.get("permissions")).get("edit"));
        // Unknown attributes are refused, so nobody can add a second one under another name.
        assertNull(profile.get("unmanagedAttributePolicy"));
    }

    @Test
    void only_ops_reads_the_suspect_list() {
        assertEquals(403, suspects(login("alice").get("access_token")));
        assertEquals(200, suspects(login("oscar").get("access_token")));
    }

    private static Map<?, ?> login(String user) {
        ResponseEntity<Map> res = form("token", Map.of("grant_type", "password", "username", user, "password", "local-only-" + user));
        assertEquals(200, res.getStatusCode().value(), String.valueOf(res.getBody()));
        return res.getBody();
    }

    private static ResponseEntity<Map> refresh(Object token) {
        return form("token", Map.of("grant_type", "refresh_token", "refresh_token", (String) token));
    }

    private static ResponseEntity<Map> form(String endpoint, Map<String, String> values) {
        LinkedMultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        values.forEach(body::add);
        body.add("client_id", "genaishield-cli");
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        return new TestRestTemplate().postForEntity(issuer() + "/protocol/openid-connect/" + endpoint, new HttpEntity<>(body, h), Map.class);
    }

    private int chat(Object token) {
        HttpHeaders h = new HttpHeaders();
        h.setBearerAuth((String) token);
        return rest.postForEntity("/api/v1/chat", new HttpEntity<>(Map.of("question", "hello"), h), String.class).getStatusCode().value();
    }

    private int suspects(Object token) {
        HttpHeaders h = new HttpHeaders();
        h.setBearerAuth((String) token);
        return rest.exchange("/actuator/sentinel", HttpMethod.GET, new HttpEntity<>(h), String.class).getStatusCode().value();
    }
}
