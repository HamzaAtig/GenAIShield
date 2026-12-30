package org.hat.genaishield.api.privacy;

import org.hat.genaishield.core.ports.out.TextAnonymizerPort;
import org.springframework.stereotype.Component;

@Component
public class DocumentTextAnonymizer implements TextAnonymizerPort {

    private final SensitiveDataSanitizer sanitizer;

    public DocumentTextAnonymizer(SensitiveDataSanitizer sanitizer) {
        this.sanitizer = sanitizer;
    }

    @Override
    public String anonymize(String text) {
        return sanitizer.sanitizeDocument(text);
    }
}
