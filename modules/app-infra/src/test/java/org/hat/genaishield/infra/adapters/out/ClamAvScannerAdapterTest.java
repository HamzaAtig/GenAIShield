package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.ports.out.AntivirusScannerPort.ScanRequest;
import org.hat.genaishield.core.ports.out.AntivirusScannerPort.ScanResult;
import org.hat.genaishield.core.ports.out.AntivirusScannerPort.ScanResult.Verdict;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ClamAvScannerAdapterTest {

    private static final ActorContext ACTOR = new ActorContext(new Identity("u1", "t1"), Set.of("USER"));

    private ScanRequest request(String content) {
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        return new ScanRequest("doc.txt", "text/plain", bytes.length, new ByteArrayInputStream(bytes));
    }

    /** A minimal clamd: reads one INSTREAM upload and answers FOUND when the bytes contain EICAR. */
    private ServerSocket fakeClamd() throws Exception {
        ServerSocket server = new ServerSocket(0);
        Thread t = new Thread(() -> {
            try (Socket s = server.accept()) {
                InputStream in = s.getInputStream();
                int b;
                while ((b = in.read()) != -1 && b != 0) { /* read the zINSTREAM command */ }
                DataInputStream data = new DataInputStream(in);
                ByteArrayOutputStream payload = new ByteArrayOutputStream();
                int len;
                while ((len = data.readInt()) != 0) {
                    byte[] chunk = new byte[len];
                    data.readFully(chunk);
                    payload.write(chunk);
                }
                boolean infected = payload.toString(StandardCharsets.UTF_8).contains("EICAR");
                String reply = infected ? "stream: Eicar-Test-Signature FOUND\0" : "stream: OK\0";
                OutputStream out = s.getOutputStream();
                out.write(reply.getBytes(StandardCharsets.US_ASCII));
                out.flush();
            } catch (Exception ignored) {
                // test teardown closes the socket
            }
        });
        t.setDaemon(true);
        t.start();
        return server;
    }

    @Test
    void reports_a_clean_file() throws Exception {
        try (ServerSocket server = fakeClamd()) {
            var adapter = new ClamAvScannerAdapter("127.0.0.1", server.getLocalPort(), 2000, 10_000_000);
            ScanResult r = adapter.scan(ACTOR, request("the canteen opens at noon"));
            assertEquals(Verdict.CLEAN, r.verdict());
            assertTrue(r.isAllowed());
        }
    }

    @Test
    void reports_an_infected_file_with_its_signature() throws Exception {
        try (ServerSocket server = fakeClamd()) {
            var adapter = new ClamAvScannerAdapter("127.0.0.1", server.getLocalPort(), 2000, 10_000_000);
            ScanResult r = adapter.scan(ACTOR, request("X5O!P%@AP EICAR-STANDARD-ANTIVIRUS-TEST-FILE"));
            assertEquals(Verdict.INFECTED, r.verdict());
            assertFalse(r.isAllowed());
            assertTrue(r.signature().orElse("").contains("Eicar"));
        }
    }

    @Test
    void fails_closed_when_clamd_is_unreachable() {
        // Nothing listens on this port: the scan must not pass the file as clean.
        var adapter = new ClamAvScannerAdapter("127.0.0.1", 1, 500, 10_000_000);
        ScanResult r = adapter.scan(ACTOR, request("anything"));
        assertEquals(Verdict.ERROR, r.verdict());
        assertFalse(r.isAllowed());
    }
}
