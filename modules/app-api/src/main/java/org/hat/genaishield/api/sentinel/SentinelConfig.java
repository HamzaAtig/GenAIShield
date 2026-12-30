package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.detection.InMemoryThreatStateStore;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatStateStore;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;
import java.time.Duration;

@Configuration
public class SentinelConfig {

    /**
     * The score of a caller is read on every request. It is reused for a few seconds, which is
     * also the time another instance takes to see a quarantine decided here.
     */
    @Bean
    ThreatMonitor threatMonitor(ThreatStateStore store,
                                @Value("${genaishield.state.cache-seconds:5}") long cacheSeconds) {
        Duration cacheFor = store instanceof InMemoryThreatStateStore ? Duration.ZERO : Duration.ofSeconds(Math.max(0, cacheSeconds));
        return new ThreatMonitor(ThreatMonitor.Settings.defaults(), Clock.systemUTC(), store, cacheFor);
    }

    @Bean
    Honeytokens honeytokens(SentinelProperties props) {
        return new Honeytokens(props.getSecret());
    }
}
