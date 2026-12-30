package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.detection.ThreatMonitor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

@Configuration
public class SentinelConfig {

    @Bean
    ThreatMonitor threatMonitor() {
        return new ThreatMonitor(ThreatMonitor.Settings.defaults(), Clock.systemUTC());
    }

    @Bean
    Honeytokens honeytokens(SentinelProperties props) {
        return new Honeytokens(props.getSecret());
    }
}
