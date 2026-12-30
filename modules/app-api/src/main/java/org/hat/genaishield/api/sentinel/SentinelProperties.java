package org.hat.genaishield.api.sentinel;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "security.sentinel")
public class SentinelProperties {

    public enum Mode {
        /** Nothing is scored, no decoy is served. */
        OFF,
        /** Scores, logs and serves decoys, never refuses a request. */
        OBSERVE,
        /** Same, and refuses the requests of a quarantined caller. */
        ENFORCE
    }

    private Mode mode = Mode.OBSERVE;
    private String secret = "";

    public Mode getMode() {
        return mode;
    }

    public void setMode(Mode mode) {
        this.mode = mode;
    }

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }
}
