package io.conduit.security;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

// Turns request.getRemoteAddr() into a rate-limit key.
// IPv4: the address itself. IPv6: its /64 prefix, because one home or server usually gets a whole
// /64 and could otherwise rotate through billions of addresses to dodge a per-address limit.
public final class ClientIpKey {

    // Starts with a hex digit or ':', contains a ':', then only hex digits, ':', '.' and an optional
    // "%zone". InetAddress parses such a string as an IPv6 literal and throws if it is invalid;
    // it never does a DNS lookup for it.
    private static final Pattern IPV6_LITERAL =
            Pattern.compile("[0-9A-Fa-f:][0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(%[0-9A-Za-z_.-]+)?");

    private ClientIpKey() {
    }

    public static String of(String remoteAddr) {
        if (remoteAddr == null || remoteAddr.isBlank()) {
            return "unknown";
        }
        if (!IPV6_LITERAL.matcher(remoteAddr).matches()) {
            // IPv4 (Tomcat always gives a literal), kept exactly as it is.
            return remoteAddr;
        }
        try {
            InetAddress address = InetAddress.getByName(remoteAddr);
            if (address instanceof Inet6Address) {
                byte[] b = address.getAddress();
                return String.format("%x:%x:%x:%x::/64",
                        pair(b, 0), pair(b, 2), pair(b, 4), pair(b, 6));
            }
            // An IPv4-mapped address (::ffff:1.2.3.4) comes back as plain IPv4: same key as 1.2.3.4.
            return address.getHostAddress();
        } catch (UnknownHostException | IllegalArgumentException e) {
            // Not a valid literal. Still a stable key, so the request is limited all the same.
            return remoteAddr;
        }
    }

    private static int pair(byte[] bytes, int index) {
        return ((bytes[index] & 0xff) << 8) | (bytes[index + 1] & 0xff);
    }
}
