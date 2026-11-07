package io.conduit.security;

import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;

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

    private boolean isBlocked(InetAddress address) {
        if (address.isAnyLocalAddress()      // 0.0.0.0
                || address.isLoopbackAddress()   // 127.x.x.x, ::1
                || address.isLinkLocalAddress()  // 169.254.x.x (cloud metadata)
                || address.isSiteLocalAddress()  // 10.x, 172.16-31.x, 192.168.x
                || address.isMulticastAddress()) {
            return true;
        }

        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            int first = bytes[0] & 0xFF;
            int second = bytes[1] & 0xFF;
            if (first == 0) return true;                              // 0.0.0.0/8
            return first == 100 && second >= 64 && second <= 127;     // 100.64.0.0/10 (carrier-grade NAT)
        }
        if (bytes.length == 16) {
            return (bytes[0] & 0xFE) == 0xFC;                         // fc00::/7 (IPv6 private)
        }
        return false;
    }
}