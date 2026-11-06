package io.conduit.security;

import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;

@Component
public class SsrfValidator {

    public boolean isSafeUrl(String urlString) {
        try {
            URI uri = URI.create(urlString);
            String host = uri.getHost();

            if (host == null || host.isBlank()) {
                return false;
            }

            // Resolve host to IP address
            InetAddress address = InetAddress.getByName(host);

            // Check if IP is loopback, site-local (private), link-local, or multicast
            if (address.isLoopbackAddress() ||
                    address.isSiteLocalAddress() ||
                    address.isLinkLocalAddress() ||
                    address.isMulticastAddress()) {
                return false;
            }

            // Additional block for common local/metadata hostnames
            String lowerHost = host.toLowerCase();
            if (lowerHost.equals("localhost") || lowerHost.equals("169.254.169.254")) {
                return false;
            }

            return true;
        } catch (Exception e) {
            // Invalid URL format or resolution failure
            return false;
        }
    }
}