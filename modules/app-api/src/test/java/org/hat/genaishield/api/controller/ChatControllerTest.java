package org.hat.genaishield.api.controller;

import org.hat.genaishield.api.dto.ChatRequest;
import org.hat.genaishield.api.privacy.SensitiveDataSanitizer;
import org.hat.genaishield.core.ports.in.ChatUseCase;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class ChatControllerTest {

    @Test
    void sanitizes_question_before_use_case_call() {
        AtomicReference<ChatUseCase.ChatCommand> captured = new AtomicReference<>();
        ChatUseCase useCase = (actor, command) -> {
            captured.set(command);
            return new ChatUseCase.ChatResult("ok", List.of());
        };

        ChatController controller = new ChatController(useCase, new SensitiveDataSanitizer());
        ChatRequest req = new ChatRequest();
        req.sessionId = "s1";
        req.provider = "MISTRAL";
        req.question = "email me at john.doe@example.com";

        var res = controller.chat(req, FixedActor.ALICE);

        assertEquals("ok", res.answer);
        assertNotNull(captured.get());
        assertFalse(captured.get().question().contains("john.doe@example.com"));
        assertTrue(captured.get().question().matches(".*\\[\\[GS_EMAIL_1_[0-9a-f]{8}]].*"), captured.get().question());
    }

    @Test
    void restores_anonymized_tokens_in_response_before_returning_to_client() {
        // The model repeats the token it was given in the question.
        ChatUseCase useCase = (actor, command) -> new ChatUseCase.ChatResult(
                "I found contact " + command.question().substring(command.question().indexOf("[[GS_")), List.of()
        );

        ChatController controller = new ChatController(useCase, new SensitiveDataSanitizer());
        ChatRequest req = new ChatRequest();
        req.sessionId = "s2";
        req.provider = "MISTRAL";
        req.question = "contact: john.doe@example.com";

        var res = controller.chat(req, FixedActor.ALICE);

        assertEquals("I found contact john.doe@example.com", res.answer);
    }

    @Test
    void a_token_the_model_made_up_is_not_restored() {
        ChatUseCase useCase = (actor, command) -> new ChatUseCase.ChatResult(
                "Guess: [[GS_EMAIL_1]]", List.of()
        );

        ChatController controller = new ChatController(useCase, new SensitiveDataSanitizer());
        ChatRequest req = new ChatRequest();
        req.sessionId = "s3";
        req.provider = "MISTRAL";
        req.question = "contact: john.doe@example.com";

        var res = controller.chat(req, FixedActor.ALICE);

        assertEquals("Guess: [[GS_EMAIL_1]]", res.answer);
    }
}
