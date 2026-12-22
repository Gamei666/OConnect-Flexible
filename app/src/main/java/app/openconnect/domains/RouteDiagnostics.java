// SPDX-License-Identifier: GPL-2.0-or-later
package app.openconnect.domains;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/** Rate-limited routing and socket diagnostics shared by the VPN workers. */
final class RouteDiagnostics {
    private static final long WINDOW_MILLIS = 10_000;

    private enum Channel {
        DNS(20), POLICY_FLOW(24), BASE_FLOW(4), DNS_FAILURE(12), DIRECT_FAILURE(12);

        final int limit;

        Channel(int limit) {
            this.limit = limit;
        }
    }

    private final BooleanSupplier enabled;
    private final Consumer<String> log;
    private final LongSupplier clock;
    private final int[] used = new int[Channel.values().length];
    private long windowStart;

    RouteDiagnostics(BooleanSupplier enabled, Consumer<String> log) {
        this(enabled, log, () -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime()));
    }

    RouteDiagnostics(BooleanSupplier enabled, Consumer<String> log, LongSupplier clock) {
        this.enabled = enabled;
        this.log = log;
        this.clock = clock;
    }

    private synchronized boolean allow(Channel channel, long now) {
        if (!enabled.getAsBoolean()) return false;
        if (now - windowStart >= WINDOW_MILLIS) {
            windowStart = now;
            Arrays.fill(used, 0);
        }
        int index = channel.ordinal();
        if (used[index] >= channel.limit) return false;
        used[index]++;
        return true;
    }

    void dns(String name, byte[] ip, ServerPolicy.Action action, long ttl, boolean proxied, long now) {
        if (allow(Channel.DNS, now)) {
            log.accept("SPLIT DNS: " + name + " -> " + ipAddress(ip) + " policy=" + action
                    + " ttl=" + ttl + "s source=" + (proxied ? "proxy" : "observed-udp"));
        }
    }

    void dnsResult(DnsWire.Question question, String result, boolean proxied, long now) {
        if (allow(Channel.DNS, now)) {
            log.accept("SPLIT DNS: " + question.name + " type=" + question.type
                    + " " + result + " source=" + (proxied ? "proxy" : "observed-udp"));
        }
    }

    void dnsFailure(DnsWire.Question question, InetAddress resolver, boolean viaVpn,
                    String transport, String phase, long elapsed, Exception error) {
        if (allow(Channel.DNS_FAILURE, clock.getAsLong())) {
            log.accept("SPLIT DNS failure: " + question.name + " type=" + question.type
                    + " path=" + (viaVpn ? "VPN" : "DIRECT")
                    + (resolver == null ? "" : " resolver=[" + resolver.getHostAddress() + "]:53")
                    + " transport=" + transport + " stage=" + phase
                    + " elapsed=" + elapsed + "ms error=" + errorText(error));
        }
    }

    void directFailure(String protocol, String phase, InetAddress destination, int port, Exception error) {
        if (allow(Channel.DIRECT_FAILURE, clock.getAsLong())) {
            log.accept("SPLIT DIRECT failure: " + protocol + " stage=" + phase
                    + (destination == null ? "" : " destination=[" + destination.getHostAddress() + "]:" + port)
                    + " error=" + errorText(error));
        }
    }

    private static String errorText(Exception error) {
        String text = error.toString();
        if (error.getCause() != null) {
            text += " cause=" + error.getCause();
        }
        text = text.replace('\r', ' ').replace('\n', ' ');
        return text.length() <= 240 ? text : text.substring(0, 240) + "...";
    }

    void flow(Packets.View packet, ServerPolicy.Decision decision, long now) {
        boolean defaultPath = decision == ServerPolicy.Decision.FULL_TUNNEL_DEFAULT
                || decision == ServerPolicy.Decision.SPLIT_TUNNEL_DEFAULT
                || decision == ServerPolicy.Decision.VPN_DNS;
        if (allow(defaultPath ? Channel.BASE_FLOW : Channel.POLICY_FLOW, now)) {
            log.accept("SPLIT FLOW: " + (packet.protocol == 6 ? "TCP " : "UDP ")
                    + "[" + ipAddress(packet.destination) + "]:" + packet.destinationPort()
                    + " -> " + decision.action + " reason=" + decision.name().toLowerCase(Locale.ROOT));
        }
    }

    private static String ipAddress(byte[] address) {
        try {
            return InetAddress.getByAddress(address).getHostAddress();
        } catch (UnknownHostException invalidPacketAddress) {
            return Packets.hex(address);
        }
    }
}
