package io.janus.threat;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.ZoneId;

/**
 * Settings for threat detection, SIEM export and Shared Signals.
 *
 * @param geoHeader     request header a trusted proxy sets to the caller's two-letter country (e.g. CF-IPCountry);
 *                      empty turns geolocation (and so impossible-travel detection) off
 * @param timezone      the organisation's time zone, for "out of hours" detections
 * @param workdayStart  first working hour (0-23), local time
 * @param workdayEnd    hour working time ends (1-24), local time
 * @param allowHttp     allow plain-http SIEM and Shared Signals endpoints on hosts other than localhost (development only)
 */
@ConfigurationProperties("janus.security")
public record SecurityProperties(String geoHeader, String timezone, Integer workdayStart, Integer workdayEnd, boolean allowHttp) {

    public SecurityProperties {
        geoHeader = geoHeader == null ? "" : geoHeader.strip();
        timezone = timezone == null || timezone.isBlank() ? "UTC" : timezone.strip();
        workdayStart = workdayStart == null ? 8 : workdayStart;
        workdayEnd = workdayEnd == null ? 20 : workdayEnd;
    }

    public ZoneId zone() {
        return ZoneId.of(timezone);
    }
}
