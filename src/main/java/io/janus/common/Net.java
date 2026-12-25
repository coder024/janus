package io.janus.common;

import jakarta.servlet.http.HttpServletRequest;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;

public final class Net {

    private Net() {}

    /** The client address. X-Forwarded-For is honoured by server.forward-headers-strategy=framework. */
    public static String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }

    public static String userAgent(HttpServletRequest request) {
        String ua = request.getHeader("User-Agent");
        return ua == null ? null : ua.length() > 300 ? ua.substring(0, 300) : ua;
    }

    /** True when ip is inside cidr (IPv4 or IPv6), e.g. "10.0.0.0/8". A bare address matches only itself. */
    public static boolean inCidr(String ip, String cidr) {
        try {
            String[] parts = cidr.trim().split("/");
            byte[] net = InetAddress.getByName(parts[0]).getAddress();
            byte[] addr = InetAddress.getByName(ip).getAddress();
            if (net.length != addr.length) return false;
            int bits = parts.length > 1 ? Integer.parseInt(parts[1]) : net.length * 8;
            int total = net.length * 8;
            if (bits < 0 || bits > total) return false;
            BigInteger mask = bits == 0 ? BigInteger.ZERO
                    : BigInteger.ONE.shiftLeft(total).subtract(BigInteger.ONE).shiftRight(total - bits).shiftLeft(total - bits);
            return new BigInteger(1, net).and(mask).equals(new BigInteger(1, addr).and(mask));
        } catch (UnknownHostException | NumberFormatException e) {
            return false;
        }
    }

    public static boolean validCidr(String cidr) {
        try {
            String[] parts = cidr.trim().split("/");
            if (parts.length > 2 || !parts[0].matches("[0-9a-fA-F:.]+")) return false;
            byte[] net = InetAddress.getByName(parts[0]).getAddress();
            if (parts.length == 2) {
                int bits = Integer.parseInt(parts[1]);
                return bits >= 0 && bits <= net.length * 8;
            }
            return true;
        } catch (UnknownHostException | NumberFormatException e) {
            return false;
        }
    }
}
