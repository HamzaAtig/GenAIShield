package org.hat.genaishield.core.domain;

/** The value could not come from a normal use of the API. */
public final class ForgedInputException extends IllegalArgumentException {
    public ForgedInputException(String message) {
        super(message);
    }
}
