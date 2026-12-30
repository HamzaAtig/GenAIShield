package org.hat.genaishield.tests;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.util.LinkedMultiValueMap;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** The other tests bring their own model beans. This one uses the real wiring, with a fake Ollama server. */
@Testcontainers
@SpringBootTest(
        classes = org.hat.genaishield.api.GenAIShieldApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "genaishield.embedding.primary=OLLAMA",
                "spring.ai.ollama.embedding.enabled=true",
                "spring.ai.mistralai.api-key=not-used"
        }
)
class OllamaWiringIT {

    @Container
    static PostgreSQLContainer<?> pg = new PostgreSQLContainer<>("pgvector/pgvector:pg16");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        r.add("spring.datasource.url", pg::getJdbcUrl);
        r.add("spring.datasource.username", pg::getUsername);
        r.add("spring.datasource.password", pg::getPassword);
        r.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", TestIssuer::url);

        HttpServer ollama = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        answer(ollama, "/api/embed", "{\"model\":\"m\",\"embeddings\":[[0.1,0.2,0.3,0.4]]}");
        answer(ollama, "/api/chat", "{\"model\":\"m\",\"created_at\":\"2026-01-01T00:00:00Z\",\"done\":true,"
                + "\"message\":{\"role\":\"assistant\",\"content\":\"At noon.\"}}");
        ollama.start();
        r.add("spring.ai.ollama.base-url", () -> "http://localhost:" + ollama.getAddress().getPort());
    }

    private static void answer(HttpServer server, String path, String json) {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        server.createContext(path, x -> {
            x.getRequestBody().readAllBytes();
            x.getResponseHeaders().set("Content-Type", "application/json");
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
    }

    @Autowired
    private TestRestTemplate rest;

    @Test
    void ingest_then_chat_with_the_real_configuration() {
        HttpHeaders h = new HttpHeaders();
        h.setBearerAuth(TestIssuer.token("tenant-a", "alice", "USER", "INGEST"));

        LinkedMultiValueMap<String, Object> form = new LinkedMultiValueMap<>();
        form.add("provider", "OLLAMA");
        form.add("file", new ByteArrayResource("The canteen opens at noon.".getBytes()) {
            @Override
            public String getFilename() {
                return "doc.txt";
            }
        });
        HttpHeaders upload = new HttpHeaders();
        upload.addAll(h);
        upload.setContentType(MediaType.MULTIPART_FORM_DATA);
        var ingested = rest.postForEntity("/api/v1/ingest", new HttpEntity<>(form, upload), Map.class);
        assertEquals(200, ingested.getStatusCode().value(), String.valueOf(ingested.getBody()));

        var chat = rest.postForEntity("/api/v1/chat",
                new HttpEntity<>(Map.of("question", "When does the canteen open?", "provider", "OLLAMA"), h), Map.class);
        assertEquals("At noon.", chat.getBody().get("answer"));
        assertEquals(1, ((List<?>) chat.getBody().get("citations")).size());
    }
}
