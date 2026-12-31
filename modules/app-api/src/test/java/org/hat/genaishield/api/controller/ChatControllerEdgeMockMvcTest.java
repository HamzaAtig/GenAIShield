package org.hat.genaishield.api.controller;

import org.hat.genaishield.api.error.ApiExceptionHandler;
import org.hat.genaishield.api.privacy.SensitiveDataSanitizer;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.in.ChatUseCase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;

import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ChatControllerEdgeMockMvcTest {

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        ChatUseCase useCase = new ChatUseCase() {
            @Override
            public ChatResult chat(ActorContext actor, ChatCommand command) {
                return new ChatResult("ok", List.of());
            }
        };
        ChatController controller = new ChatController(useCase, new SensitiveDataSanitizer());
        this.mockMvc = MockMvcBuilders.standaloneSetup(controller).setCustomArgumentResolvers(new FixedActor())
                .setControllerAdvice(new ApiExceptionHandler())
                .build();
    }

    @Test
    void returns_400_when_provider_is_invalid() throws Exception {
        mockMvc.perform(post("/api/v1/chat")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sessionId":"s1","provider":"BAD","question":"hello"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", is("bad_request")));
    }

    @Test
    void returns_400_when_question_missing() throws Exception {
        mockMvc.perform(post("/api/v1/chat")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sessionId":"s1","provider":"MISTRAL"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", is("bad_request")));
    }

    @Test
    void returns_400_when_the_session_id_is_free_text() throws Exception {
        // The session id is written to the audit log as given: only a plain identifier is accepted.
        mockMvc.perform(post("/api/v1/chat")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sessionId":"jean.dupont@example.com card 4111 1111 1111 1111","provider":"MISTRAL","question":"hello"}
                                """))
                .andExpect(status().isBadRequest());
    }

    @Test
    void an_unknown_provider_is_refused_without_naming_a_class() throws Exception {
        mockMvc.perform(post("/api/v1/chat")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sessionId":"s1","provider":"GPT","question":"hello"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", is("Unknown provider. Use MISTRAL or OLLAMA.")));
    }

    @Test
    void a_body_that_cannot_be_parsed_is_a_400_that_says_nothing_of_the_parser() throws Exception {
        for (String body : List.of("{\"question\": \"hello\", \"provider\":", "[1, 2, 3]", "",
                "{\"question\": {\"a\": [1, 2]}, \"provider\": 5}")) {
            mockMvc.perform(post("/api/v1/chat").contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error", is("bad_request")))
                    .andExpect(jsonPath("$.message", is("Invalid request")));
        }
    }

    @Test
    void a_wrong_media_type_is_a_client_error_not_a_server_error() throws Exception {
        mockMvc.perform(post("/api/v1/chat").contentType(MediaType.TEXT_PLAIN).content("hello"))
                .andExpect(status().isUnsupportedMediaType())
                .andExpect(jsonPath("$.error", is("unsupported_media_type")));
        mockMvc.perform(post("/api/v1/chat").contentType(MediaType.APPLICATION_JSON).accept(MediaType.APPLICATION_XML)
                        .content("""
                                {"sessionId":"s1","provider":"MISTRAL","question":"hello"}
                                """))
                .andExpect(status().isNotAcceptable())
                .andExpect(jsonPath("$.error", is("not_acceptable")));
    }

    @Test
    void a_message_of_a_library_never_reaches_the_answer() {
        ApiExceptionHandler handler = new ApiExceptionHandler();
        for (String internal : List.of(
                "No enum constant org.hat.genaishield.core.domain.AiProviderId.GPT",
                "For input string: \"x\" under java.lang.NumberFormatException",
                "Unexpected character ('n' (code 110)) at [Source: REDACTED; line: 1, column: 2]",
                "Cannot deserialize value of type `java.lang.String` from Object value")) {
            assertEquals("Invalid request",
                    handler.handleBadRequest(new IllegalArgumentException(internal)).getBody().get("message"), internal);
        }
        // A message written in this code base is kept: it tells the caller what to correct.
        assertEquals("question is required",
                handler.handleBadRequest(new IllegalArgumentException("question is required")).getBody().get("message"));
        assertEquals("Invalid request", handler.handleBadRequest(new IllegalArgumentException((String) null)).getBody().get("message"));
        // An unexpected failure is a 500 with a fixed message.
        var unexpected = handler.handleUnexpected(new IllegalStateException("connection to 10.0.0.5:5432 refused"));
        assertEquals(500, unexpected.getStatusCode().value());
        assertEquals("Unexpected server error", unexpected.getBody().get("message"));
    }

    @Test
    void answers_a_valid_question() throws Exception {
        mockMvc.perform(post("/api/v1/chat")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sessionId":"s1","provider":"MISTRAL","question":"hello"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.answer", is("ok")));
    }
}
