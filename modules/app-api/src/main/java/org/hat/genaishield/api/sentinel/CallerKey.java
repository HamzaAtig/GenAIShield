package org.hat.genaishield.api.sentinel;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Network address of the connection. Headers such as X-Tenant-Id or X-Forwarded-For are chosen by
 * the caller, so they are never used here.
 */
final class CallerKey {

    private CallerKey() {
    }

    static String of(String remoteAddr) {
        if (remoteAddr == null || remoteAddr.isBlank()) return "unknown";
        if (remoteAddr.indexOf(':') < 0) return remoteAddr;
        try {
            InetAddress a = InetAddress.getByName(remoteAddr);
            if (!(a instanceof Inet6Address)) return a.getHostAddress();
            // One customer usually owns a whole /64: counting single addresses would be easy to escape.
            byte[] b = a.getAddress();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i += 2) {
                sb.append(Integer.toHexString(((b[i] & 0xff) << 8) | (b[i + 1] & 0xff))).append(':');
            }
            return sb.append(":/64").toString();
        } catch (UnknownHostException e) {
            return "unknown";
        }
    }
}
