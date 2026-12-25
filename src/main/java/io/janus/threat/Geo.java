package io.janus.threat;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Locale;
import java.util.Map;

/**
 * Where a request came from, at country level. Janus doesn't ship an IP geolocation database: it trusts the
 * country header set by the proxy or CDN in front of it (Cloudflare, Fastly, CloudFront and Render's edge can all
 * add one). Only enable the header when that proxy overwrites it, or callers could claim any country.
 */
@Component
public class Geo {

    /** Approximate centre of each country (lat, lon), enough to judge impossible travel. */
    static final Map<String, double[]> CENTRES = Map.ofEntries(
            Map.entry("IN", new double[]{21.0, 78.0}), Map.entry("US", new double[]{39.8, -98.6}), Map.entry("GB", new double[]{54.0, -2.0}),
            Map.entry("DE", new double[]{51.2, 10.4}), Map.entry("FR", new double[]{46.6, 2.2}), Map.entry("NL", new double[]{52.1, 5.3}),
            Map.entry("IE", new double[]{53.4, -8.2}), Map.entry("ES", new double[]{40.4, -3.7}), Map.entry("IT", new double[]{42.8, 12.6}),
            Map.entry("SE", new double[]{62.0, 15.0}), Map.entry("PL", new double[]{52.1, 19.4}), Map.entry("RU", new double[]{61.5, 105.3}),
            Map.entry("UA", new double[]{48.4, 31.2}), Map.entry("TR", new double[]{39.0, 35.2}), Map.entry("AE", new double[]{23.4, 53.8}),
            Map.entry("SA", new double[]{23.9, 45.1}), Map.entry("IL", new double[]{31.0, 34.9}), Map.entry("EG", new double[]{26.8, 30.8}),
            Map.entry("NG", new double[]{9.1, 8.7}), Map.entry("KE", new double[]{-0.0, 37.9}), Map.entry("ZA", new double[]{-30.6, 22.9}),
            Map.entry("CN", new double[]{35.9, 104.2}), Map.entry("HK", new double[]{22.3, 114.2}), Map.entry("JP", new double[]{36.2, 138.3}),
            Map.entry("KR", new double[]{35.9, 127.8}), Map.entry("SG", new double[]{1.35, 103.8}), Map.entry("MY", new double[]{4.2, 101.9}),
            Map.entry("ID", new double[]{-0.8, 113.9}), Map.entry("TH", new double[]{15.9, 100.9}), Map.entry("VN", new double[]{14.1, 108.3}),
            Map.entry("PH", new double[]{12.9, 121.8}), Map.entry("BD", new double[]{23.7, 90.4}), Map.entry("PK", new double[]{30.4, 69.3}),
            Map.entry("LK", new double[]{7.9, 80.8}), Map.entry("NP", new double[]{28.4, 84.1}), Map.entry("AU", new double[]{-25.3, 133.8}),
            Map.entry("NZ", new double[]{-40.9, 174.9}), Map.entry("CA", new double[]{56.1, -106.3}), Map.entry("MX", new double[]{23.6, -102.6}),
            Map.entry("BR", new double[]{-14.2, -51.9}), Map.entry("AR", new double[]{-38.4, -63.6}), Map.entry("CL", new double[]{-35.7, -71.5}),
            Map.entry("CO", new double[]{4.6, -74.3}), Map.entry("RO", new double[]{45.9, 24.97}), Map.entry("CH", new double[]{46.8, 8.2}),
            Map.entry("BE", new double[]{50.5, 4.5}), Map.entry("PT", new double[]{39.4, -8.2}), Map.entry("NO", new double[]{60.5, 8.5}),
            Map.entry("FI", new double[]{61.9, 25.7}), Map.entry("DK", new double[]{56.3, 9.5}));

    private final SecurityProperties props;

    public Geo(SecurityProperties props) {
        this.props = props;
    }

    /** The caller's country for the current request, or null when unknown. */
    public String country() {
        if (props.geoHeader().isEmpty()) return null;
        if (!(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a)) return null;
        HttpServletRequest r = a.getRequest();
        String v = r.getHeader(props.geoHeader());
        if (v == null) return null;
        v = v.strip().toUpperCase(Locale.ROOT);
        return v.matches("[A-Z]{2}") && !v.equals("XX") && !v.equals("T1") ? v : null;   // XX unknown, T1 Tor (Cloudflare)
    }

    /** Great-circle distance between two countries' centres, in km; -1 when either is unknown. */
    public static double distanceKm(String a, String b) {
        double[] p = CENTRES.get(a), q = CENTRES.get(b);
        if (p == null || q == null) return -1;
        double dLat = Math.toRadians(q[0] - p[0]), dLon = Math.toRadians(q[1] - p[1]);
        double h = Math.pow(Math.sin(dLat / 2), 2) + Math.cos(Math.toRadians(p[0])) * Math.cos(Math.toRadians(q[0])) * Math.pow(Math.sin(dLon / 2), 2);
        return 2 * 6371 * Math.asin(Math.sqrt(h));
    }
}
