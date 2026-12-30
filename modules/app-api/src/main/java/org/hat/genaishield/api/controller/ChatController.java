package org.hat.genaishield.api.controller;

import org.hat.genaishield.api.dto.ChatRequest;
import org.hat.genaishield.api.dto.ChatResponse;
import org.hat.genaishield.api.privacy.SensitiveDataSanitizer;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.AiProviderId;
import org.hat.genaishield.core.domain.DocumentRef;
import org.hat.genaishield.core.ports.in.ChatUseCase;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.List;


@RestController
@RequestMapping("/api/v1/chat")
public class ChatController {

    private final ChatUseCase chatUseCase;
    private final SensitiveDataSanitizer sanitizer;

    public ChatController(ChatUseCase chatUseCase, SensitiveDataSanitizer sanitizer) {
        this.chatUseCase = chatUseCase;
        this.sanitizer = sanitizer;
    }

    @PostMapping
    public ChatResponse chat(@RequestBody ChatRequest req,
                             ActorContext actor) {
        SensitiveDataSanitizer.SanitizationResult<ChatRequest> sanitized = sanitizer.sanitizeAnnotatedWithContext(req);
        ChatRequest sanitizedReq = sanitized.value();

        var cmd = new ChatUseCase.ChatCommand(
                sanitizedReq.sessionId == null ? "default" : sanitizedReq.sessionId,
                sanitizedReq.question,
                AiProviderId.from(sanitizedReq.provider == null ? "MISTRAL" : sanitizedReq.provider),
                (sanitizedReq.documentId == null || sanitizedReq.documentId.isBlank()) ? null : new DocumentRef(sanitizedReq.documentId)
        );

        var res = chatUseCase.chat(actor, cmd);

        ChatResponse out = new ChatResponse();
        out.answer = sanitized.context().restore(res.answer());
        out.citations = res.citations().stream().map(c -> {
            ChatResponse.CitationDto dto = new ChatResponse.CitationDto();
            dto.documentId = c.documentId();
            dto.chunkId = c.chunkId();
            dto.score = c.score();
            return dto;
        }).toList();

        return out;
    }

    /**
     * Streamed answer over server-sent events. The input checks run first, so a blocked prompt
     * sends only a "refusal" event. The answer is held until it has passed every output check, so
     * a leak, a canary or an ungrounded answer never reaches the client.
     *
     * <p>Events: "delta" (a piece of the answer), "done" (citations), "refusal" (blocked).
     */
    @PostMapping(value = "/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter chatStream(@RequestBody ChatRequest req, ActorContext actor) {
        SensitiveDataSanitizer.SanitizationResult<ChatRequest> sanitized = sanitizer.sanitizeAnnotatedWithContext(req);
        ChatRequest sanitizedReq = sanitized.value();

        var cmd = new ChatUseCase.ChatCommand(
                sanitizedReq.sessionId == null ? "default" : sanitizedReq.sessionId,
                sanitizedReq.question,
                AiProviderId.from(sanitizedReq.provider == null ? "MISTRAL" : sanitizedReq.provider),
                (sanitizedReq.documentId == null || sanitizedReq.documentId.isBlank()) ? null : new DocumentRef(sanitizedReq.documentId)
        );

        SseEmitter emitter = new SseEmitter(60_000L);
        try {
            chatUseCase.chatStream(actor, cmd, new ChatUseCase.ChatStream() {
                @Override
                public void onDelta(String text) {
                    send(SseEmitter.event().name("delta").data(sanitized.context().restore(text)));
                }

                @Override
                public void onComplete(List<ChatUseCase.Citation> citations) {
                    List<ChatResponse.CitationDto> dtos = citations.stream().map(c -> {
                        ChatResponse.CitationDto dto = new ChatResponse.CitationDto();
                        dto.documentId = c.documentId();
                        dto.chunkId = c.chunkId();
                        dto.score = c.score();
                        return dto;
                    }).toList();
                    send(SseEmitter.event().name("done").data(dtos));
                    emitter.complete();
                }

                @Override
                public void onRefusal(String message) {
                    send(SseEmitter.event().name("refusal").data(message));
                    emitter.complete();
                }

                private void send(SseEmitter.SseEventBuilder event) {
                    try {
                        emitter.send(event);
                    } catch (IOException e) {
                        emitter.completeWithError(e);
                    }
                }
            });
        } catch (RuntimeException e) {
            emitter.completeWithError(e);
        }
        return emitter;
    }
}
