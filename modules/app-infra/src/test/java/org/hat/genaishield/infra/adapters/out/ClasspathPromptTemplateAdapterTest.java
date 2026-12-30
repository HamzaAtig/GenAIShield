package org.hat.genaishield.infra.adapters.out;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ClasspathPromptTemplateAdapterTest {

    @Test
    void inserted_text_is_never_scanned_again() {
        String out = ClasspathPromptTemplateAdapter.applyVariables("Q: {{question}} C: {{context}} {{unknown}}",
                Map.of("question", "{{context}} $1 \\", "context", "{{question}}"));
        assertEquals("Q: {{context}} $1 \\ C: {{question}} {{unknown}}", out);
    }
}
