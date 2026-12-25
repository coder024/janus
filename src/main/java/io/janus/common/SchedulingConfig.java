package io.janus.common;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/** Background jobs: start/end dates, request expiry, review deadlines, provisioning. Off in tests, which call them directly. */
@Configuration
@EnableScheduling
@ConditionalOnProperty(value = "janus.jobs-enabled", havingValue = "true", matchIfMissing = true)
public class SchedulingConfig {
}
