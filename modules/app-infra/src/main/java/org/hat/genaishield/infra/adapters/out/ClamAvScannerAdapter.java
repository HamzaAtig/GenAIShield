package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AntivirusScannerPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Streams an uploaded file to a clamd daemon with the INSTREAM command and reads its verdict.
 * It never buffers the whole file: chunks go out as they are read. Anything that stops a clean
 * verdict from coming back (clamd down, a timeout, a protocol error) is reported as ERROR, which
 * the ingest treats as "not allowed": the scanner fails closed, so an unscanned file is refused
 * rather than stored.
 */
public final class ClamAvScannerAdapter implements AntivirusScannerPort {

    private static final Logger LOG = LoggerFactory.getLogger(ClamAvScannerAdapter.class);
    private static final int CHUNK = 32 * 1024;

    private final String host;
    private final int port;
    private final int timeoutMs;
    private final long maxBytes;

    public ClamAvScannerAdapter(String host, int port, int timeoutMs, long maxBytes) {
        this.host = host;
        this.port = port;
        this.timeoutMs = timeoutMs;
        this.maxBytes = maxBytes;
    }

    @Override
    public ScanResult scan(ActorContext actor, ScanRequest request) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            socket.setSoTimeout(timeoutMs);
            try (OutputStream raw = socket.getOutputStream();
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(raw));
                 InputStream in = socket.getInputStream();
                 InputStream file = request.stream()) {

                out.write("zINSTREAM\0".getBytes(StandardCharsets.US_ASCII));
                byte[] buf = new byte[CHUNK];
                long total = 0;
                int n;
                while ((n = file.read(buf)) != -1) {
                    if (n == 0) continue;
                    total += n;
                    if (total > maxBytes) {
                        out.writeInt(0); // close the stream so clamd does not block
                        out.flush();
                        return new ScanResult(ScanResult.Verdict.ERROR, "size-limit-exceeded");
                    }
                    out.writeInt(n);
                    out.write(buf, 0, n);
                }
                out.writeInt(0); // zero-length chunk ends the stream
                out.flush();

                return interpret(readReply(in));
            }
        } catch (IOException e) {
            LOG.warn("ClamAV scan failed for {}: {}", request.filename(), e.toString());
            return new ScanResult(ScanResult.Verdict.ERROR, "scanner-unavailable");
        }
    }

    private static String readReply(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == 0 || b == '\n') break; // clamd ends with NUL (z) or newline (n)
            bos.write(b);
        }
        return bos.toString(StandardCharsets.US_ASCII).trim();
    }

    private static ScanResult interpret(String reply) {
        String lower = reply.toLowerCase(Locale.ROOT);
        if (reply.endsWith("OK")) {
            return new ScanResult(ScanResult.Verdict.CLEAN, null);
        }
        if (reply.contains("FOUND")) {
            String sig = reply.replaceFirst("^stream:\\s*", "").replaceFirst("\\s*FOUND$", "");
            return new ScanResult(ScanResult.Verdict.INFECTED, sig);
        }
        if (lower.contains("size limit")) {
            return new ScanResult(ScanResult.Verdict.SUSPICIOUS, "size-limit");
        }
        return new ScanResult(ScanResult.Verdict.ERROR, reply.isBlank() ? "no-reply" : reply);
    }
}
