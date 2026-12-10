package io.conduit.security;

import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;

@Component
public class SsrfValidator {

    public boolean isSafeUrl(String urlString) {
        try {
            URI uri = URI.create(urlString);

            // 1. Only http and https
            String scheme = uri.getScheme();
            if (scheme == null
                    || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
                return false;
            }

            // 2. No user:password@ tricks in the URL
            if (uri.getUserInfo() != null) {
                return false;
            }

            // 3. Must have a host
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return false;
            }

            // 4. Check EVERY IP the host resolves to, not just the first
            for (InetAddress address : InetAddress.getAllByName(host)) {
                if (isBlocked(address)) {
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            // Bad URL or DNS failure: fail closed
            return false;
        }
    }

    // Note: Java already turns IPv4-mapped IPv6 (::ffff:a.b.c.d) into a plain IPv4 address,
    // so those are checked by the IPv4 rules below without extra code.
    private boolean isBlocked(InetAddress address) throws UnknownHostException {
        if (address.isAnyLocalAddress()      // 0.0.0.0, ::
                || address.isLoopbackAddress()   // 127.x.x.x, ::1
                || address.isLinkLocalAddress()  // 169.254.x.x (cloud metadata), fe80::/10
                || address.isSiteLocalAddress()  // 10.x, 172.16-31.x, 192.168.x
                || address.isMulticastAddress()) { // 224.0.0.0/4, ff00::/8
            return true;
        }

        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            int first = bytes[0] & 0xFF;
            int second = bytes[1] & 0xFF;
            if (first == 0) return true;                                  // 0.0.0.0/8
            if (first == 100 && second >= 64 && second <= 127) return true; // 100.64.0.0/10 (carrier-grade NAT)
            if (first == 198 && (second == 18 || second == 19)) return true; // 198.18.0.0/15 (benchmarking)
            return first >= 240;                                          // 240.0.0.0/4 reserved, incl. 255.255.255.255
        }
        if (bytes.length == 16) {
            if ((bytes[0] & 0xFE) == 0xFC) return true;                   // fc00::/7 (IPv6 private)

            // IPv6 forms that carry an IPv4 address inside: a gateway may forward them to that
            // IPv4 address, so the inner address must pass the same checks.
            byte[] embedded = embeddedIpv4(bytes);
            if (embedded != null) {
                return isBlocked(InetAddress.getByAddress(embedded));
            }
        }
        return false;
    }

    // Returns the IPv4 bytes inside a NAT64 or 6to4 address, or null for any other address.
    private static byte[] embeddedIpv4(byte[] v6) {
        // NAT64 well-known prefix 64:ff9b::/96 -> IPv4 is the last 4 bytes
        if ((v6[0] & 0xFF) == 0x00 && (v6[1] & 0xFF) == 0x64
                && (v6[2] & 0xFF) == 0xFF && (v6[3] & 0xFF) == 0x9B
                && allZero(v6, 4, 12)) {
            return Arrays.copyOfRange(v6, 12, 16);
        }
        // 6to4 2002::/16 -> IPv4 is bytes 2 to 5
        if ((v6[0] & 0xFF) == 0x20 && (v6[1] & 0xFF) == 0x02) {
            return Arrays.copyOfRange(v6, 2, 6);
        }
        return null;
    }

    private static boolean allZero(byte[] bytes, int from, int to) {
        for (int i = from; i < to; i++) {
            if (bytes[i] != 0) return false;
        }
        return true;
    }
}