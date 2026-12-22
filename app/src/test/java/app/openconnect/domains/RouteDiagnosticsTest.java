package app.openconnect.domains;

import org.junit.Test;

import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class RouteDiagnosticsTest {
    @Test public void upstreamFailuresAreOptInAndRateLimitedSeparatelyFromDirectFailures() throws Exception {
        AtomicBoolean enabled = new AtomicBoolean(false);
        AtomicLong clock = new AtomicLong();
        List<String> messages = new ArrayList<>();
        RouteDiagnostics diagnostics = new RouteDiagnostics(enabled::get, messages::add, clock::get);
        DnsWire.Question question = new DnsWire.Question("example.org", 1, 0, 0);
        InetAddress resolver = InetAddress.getByName("192.0.2.53");
        SocketTimeoutException error = new SocketTimeoutException("Poll timed out");

        diagnostics.dnsFailure(question, resolver, true, "UDP", "receive", 2501, error);
        assertTrue(messages.isEmpty());

        enabled.set(true);
        for (int attempt = 0; attempt < 20; attempt++) {
            diagnostics.dnsFailure(question, resolver, true, "UDP", "receive", 2501, error);
        }
        assertEquals(12, messages.size());
        assertEquals("SPLIT DNS failure: example.org type=1 path=VPN resolver=[192.0.2.53]:53"
                + " transport=UDP stage=receive elapsed=2501ms error=java.net.SocketTimeoutException: Poll timed out",
                messages.get(0));
        diagnostics.directFailure("TCP", "local_to_remote", null, 0, error);
        assertEquals(13, messages.size());

        clock.set(10_000);
        diagnostics.dnsFailure(question, resolver, true, "UDP", "receive", 2501, error);
        assertEquals(14, messages.size());
    }
}
