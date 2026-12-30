package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.PromptTemplatePort;
import org.springframework.core.io.ClassPathResource;
import org.springframework.util.StreamUtils;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ClasspathPromptTemplateAdapter implements PromptTemplatePort {

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{\\{(\\w+)}}");

    private final String basePath;

    public ClasspathPromptTemplateAdapter(String basePath) {
        this.basePath = (basePath == null || basePath.isBlank()) ? "prompts" : basePath;
    }

    @Override
    public String render(String templateId, Map<String, Object> variables) {
        String raw = load(templateId);
        return applyVariables(raw, variables);
    }

    private String load(String templateId) {
        try {
            // templateId "chat.system" -> "prompts/chat.system.txt"
            String path = basePath + "/" + templateId + ".txt";
            ClassPathResource r = new ClassPathResource(path);
            if (!r.exists()) throw new IllegalStateException("Missing template: " + path);
            return StreamUtils.copyToString(r.getInputStream(), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Unable to load prompt template: " + templateId, e);
        }
    }

    /** Single pass: an inserted value is never scanned again, so "{{...}}" in user text stays plain text. */
    static String applyVariables(String raw, Map<String, Object> variables) {
        if (variables == null || variables.isEmpty()) return raw;
        return PLACEHOLDER.matcher(raw).replaceAll(m -> {
            String name = m.group(1);
            if (!variables.containsKey(name)) return Matcher.quoteReplacement(m.group());
            Object value = variables.get(name);
            return Matcher.quoteReplacement(value == null ? "" : String.valueOf(value));
        });
    }
}
