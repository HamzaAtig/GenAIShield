package org.hat.genaishield.core.ports.out;

/** Removes personal data and secrets from a document before it is stored or sent to a provider. */
@FunctionalInterface
public interface TextAnonymizerPort {
    String anonymize(String text);
}
