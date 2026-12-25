package io.janus.threat;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Detection scans, SIEM delivery and Shared Signals delivery. Off in tests, which call them directly. */
@Component
@ConditionalOnProperty(value = "janus.jobs-enabled", havingValue = "true", matchIfMissing = true)
public class ThreatJobs {

    private static final Logger log = LoggerFactory.getLogger(ThreatJobs.class);

    private final Detections detections;
    private final Siem siem;
    private final Signals signals;
    private final JdbcClient db;

    public ThreatJobs(Detections detections, Siem siem, Signals signals, JdbcClient db) {
        this.detections = detections;
        this.siem = siem;
        this.signals = signals;
        this.db = db;
    }

    @Scheduled(fixedDelayString = "${janus.security.scan-interval:30s}", initialDelayString = "20s")
    public void scan() {
        try {
            detections.scan();
        } catch (RuntimeException e) {
            log.error("Detection scan failed", e);
        }
    }

    @Scheduled(fixedDelayString = "5s", initialDelayString = "10s")
    public void siem() {
        try {
            siem.deliver();
        } catch (RuntimeException e) {
            log.error("SIEM delivery failed", e);
        }
    }

    @Scheduled(fixedDelayString = "3s", initialDelayString = "10s")
    public void signals() {
        try {
            signals.deliver();
        } catch (RuntimeException e) {
            log.error("Shared Signals delivery failed", e);
        }
    }

    @Scheduled(fixedDelayString = "1h", initialDelayString = "1m")
    public void tidy() {
        db.sql("DELETE FROM blocked_ips WHERE expires_at < now() - interval '30 days'").update();
        db.sql("DELETE FROM signal_log WHERE at < now() - interval '90 days'").update();
    }
}
