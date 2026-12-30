package org.hat.genaishield.api.security;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "security.rate-limit")
public class RateLimitProperties {
    private long capacityPerMinute = 60;

    /** Per network address, before the token is read. Higher, since many people can share an address. */
    private long addressCapacityPerMinute = 600;

    public long getAddressCapacityPerMinute() {
        return addressCapacityPerMinute;
    }

    public void setAddressCapacityPerMinute(long addressCapacityPerMinute) {
        this.addressCapacityPerMinute = addressCapacityPerMinute;
    }

    public long getCapacityPerMinute() {
        return capacityPerMinute;
    }

    public void setCapacityPerMinute(long capacityPerMinute) {
        this.capacityPerMinute = capacityPerMinute;
    }
}
