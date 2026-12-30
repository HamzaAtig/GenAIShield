package org.hat.genaishield.api.controller;

import org.hat.genaishield.api.privacy.SensitiveDataSanitizer;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.in.ChatUseCase;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ChatStreamControllerMockMvcTest {

    private String bodyOf(ChatUseCase useCase) throws Exception {
        ChatController controller = new ChatController(useCase, new SensitiveDataSanitizer());
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setCustomArgumentResolvers(new FixedActor()).build();

        MvcResult started = mockMvc.perform(post("/api/v1/chat/stream")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"s1\",\"provider\":\"MISTRAL\",\"question\":\"hi\"}"))
                .andExpect(request().asyncStarted())
                .andReturn();

        return mockMvc.perform(asyncDispatch(started))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    @Test
    void the_stream_endpoint_emits_delta_then_done() throws Exception {
        ChatUseCase useCase = new ChatUseCase() {
            @Override
            public ChatResult chat(ActorContext actor, ChatCommand command) {
                return new ChatResult("streamed-answer",
                        new ArrayList<>(List.of(new Citation("doc-1", "c1", 0.9))));
            }
        };
        String body = bodyOf(useCase);
        assertTrue(body.contains("event:delta"), body);
        assertTrue(body.contains("streamed-answer"), body);
        assertTrue(body.contains("event:done"), body);
    }

    @Test
    void a_refusal_streams_a_refusal_event_and_no_answer() throws Exception {
        ChatUseCase useCase = new ChatUseCase() {
            @Override
            public ChatResult chat(ActorContext actor, ChatCommand command) {
                throw new AssertionError("chat must not be called on the refusal path");
            }

            @Override
            public void chatStream(ActorContext actor, ChatCommand command, ChatStream sink) {
                sink.onRefusal("I can't comply with that request due to security policy constraints.");
            }
        };
        String body = bodyOf(useCase);
        assertTrue(body.contains("event:refusal"), body);
        assertTrue(body.contains("security policy"), body);
        assertFalse(body.contains("event:done"), body);
    }
}
