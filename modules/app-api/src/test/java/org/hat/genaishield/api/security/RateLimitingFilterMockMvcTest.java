package org.hat.genaishield.api.security;

import org.hat.genaishield.api.controller.ChatController;
import org.hat.genaishield.api.error.ApiExceptionHandler;
import org.hat.genaishield.api.privacy.SensitiveDataSanitizer;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.in.ChatUseCase;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RateLimitingFilterMockMvcTest {

    @Test
    void returns_429_after_capacity_exceeded_with_mockmvc() throws Exception {
        ChatUseCase useCase = new ChatUseCase() {
            @Override
            public ChatResult chat(ActorContext actor, ChatCommand command) {
                return new ChatResult("ok", List.of());
            }
        };
        ChatController controller = new ChatController(useCase, new SensitiveDataSanitizer());

        RateLimitingFilter filter = new RateLimitingFilter("test", 1, r -> java.util.Optional.of(r.getRemoteAddr()));

        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setCustomArgumentResolvers(new org.springframework.web.method.support.HandlerMethodArgumentResolver() {
                    @Override
                    public boolean supportsParameter(org.springframework.core.MethodParameter p) {
                        return p.getParameterType() == ActorContext.class;
                    }

                    @Override
                    public Object resolveArgument(org.springframework.core.MethodParameter p,
                                                  org.springframework.web.method.support.ModelAndViewContainer m,
                                                  org.springframework.web.context.request.NativeWebRequest r,
                                                  org.springframework.web.bind.support.WebDataBinderFactory b) {
                        return new ActorContext(new org.hat.genaishield.core.domain.Identity("u1", "t1"), java.util.Set.of("USER"));
                    }
                })
                .setControllerAdvice(new ApiExceptionHandler())
                .addFilters(filter)
                .build();

        mockMvc.perform(post("/api/v1/chat")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sessionId":"s1","provider":"MISTRAL","question":"hello"}
                                """))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/v1/chat")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sessionId":"s2","provider":"MISTRAL","question":"hello"}
                                """))
                .andExpect(status().isTooManyRequests());
    }
}
