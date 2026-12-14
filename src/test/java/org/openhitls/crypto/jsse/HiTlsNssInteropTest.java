/*
 * Copyright (c) 2026 openHiTLS. All Rights Reserved.
 *
 * hitls4j is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *     http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package org.openhitls.crypto.jsse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;

import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestName;
import org.openhitls.crypto.BaseTest;

/**
 * DTLS between this provider and NSS, the TLS library of Mozilla that comes with most Linux
 * systems, over UDP on the loopback interface. NSS shares no code with openHiTLS and has
 * DTLS 1.3, which the JDK lacks. The tests are left out unless they are asked for:
 *
 * <pre>mvn test -Dtest=HiTlsNssInteropTest -Dhitls4j.test.nss=true</pre>
 *
 * <p>The environment variable {@code HITLS4J_TEST_NSS=true} does the same. The tests need
 * {@code python3} (another interpreter is named with {@code -Dhitls4j.test.python=...}), the NSS
 * libraries {@code libnss3.so}, {@code libssl3.so} and {@code libnspr4.so}, and the NSS tools
 * {@code certutil} and {@code pk12util}. NSS is driven by {@code nss/nsspeer.py} from the test
 * resources, one process per handshake. The cases were written against NSS 3.98.
 *
 * <p>Each handshake is followed by application data in both directions. What NSS reports about
 * the connection (version, cipher suite, group, peer) is compared with the session of the engine
 * and with the hello messages on the wire.
 */
public class HiTlsNssInteropTest extends BaseTest {
    /** System property that switches the tests on. */
    private static final String SWITCH = "hitls4j.test.nss";
    /** Environment variable that switches the tests on. */
    private static final String SWITCH_VARIABLE = "HITLS4J_TEST_NSS";
    /** System property with the Python interpreter to use. */
    private static final String PYTHON = "hitls4j.test.python";
    private static final boolean TRACE = Boolean.getBoolean("hitls4j.test.trace");

    private static final String DTLS13 = "DTLSv1.3";
    private static final String DTLS12 = "DTLSv1.2";
    // Versions as NSS numbers them.
    private static final String NSS_DTLS12 = "0303";
    private static final String NSS_DTLS13 = "0304";
    private static final String HYBRID = "X25519MLKEM768";
    private static final String[] SUITES_13 = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256"};
    private static final String SERVER = "CN=localhost";
    private static final String CLIENT = "CN=hitls4j test client";
    private static final int HANDSHAKE_MILLIS = 15000;
    private static final int DATA_MILLIS = 10000;
    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

    private static Path directory;
    private static String python;

    @Rule
    public final TestName test = new TestName();

    // ---- NSS ----------------------------------------------------------------------------------

    private static boolean enabled() {
        String value = System.getProperty(SWITCH);
        if (value == null) {
            value = System.getenv(SWITCH_VARIABLE);
        }
        return value != null && (value.trim().equalsIgnoreCase("true") || value.trim().equals("1"));
    }

    @BeforeClass
    public static void prepareNss() throws Exception {
        assumeTrue("The NSS interoperability tests run with -D" + SWITCH + "=true or " + SWITCH_VARIABLE + "=true",
            enabled());
        python = System.getProperty(PYTHON, "python3");
        directory = Files.createTempDirectory("hitls4j-nss");
        try (InputStream in = HiTlsNssInteropTest.class.getResourceAsStream("/nss/nsspeer.py")) {
            assertNotNull("nss/nsspeer.py is missing from the test resources", in);
            Files.copy(in, script());
        }
        List<String> version = run(python, "-I", "-u", script().toString(), "version");
        Path root = directory.resolve("root.der");
        Files.write(root, TestPki.root().certificate.getEncoded());
        // NSS gives one nickname to all certificates of a subject, so every key type has its own database.
        for (String key : new String[] {TestPki.EC, TestPki.RSA}) {
            Files.createDirectory(database(key));
            run("certutil", "-N", "-d", "sql:" + database(key), "--empty-password");
            run("certutil", "-A", "-d", "sql:" + database(key), "-n", "root", "-t", "CT,C,C", "-i", root.toString());
            importIdentity(key, "server", TestPki.server(key));
            importIdentity(key, "client", TestPki.client(key));
        }
        System.out.println("HiTlsNssInteropTest: " + version + ", Java " + System.getProperty("java.version"));
    }

    @AfterClass
    public static void removeNssFiles() throws IOException {
        if (directory == null) {
            return;
        }
        try (Stream<Path> files = Files.walk(directory)) {
            for (Path file : files.sorted(Comparator.reverseOrder()).collect(Collectors.toList())) {
                Files.deleteIfExists(file);
            }
        }
        directory = null;
    }

    private static Path script() {
        return directory.resolve("nsspeer.py");
    }

    private static Path database(String key) {
        return directory.resolve("db-" + key);
    }

    /** Runs a tool to its end and returns what it printed. */
    private static List<String> run(String... command) throws Exception {
        Process process;
        try {
            process = new ProcessBuilder(command).redirectErrorStream(true).start();
        } catch (IOException e) {
            throw new IllegalStateException("Cannot run " + command[0] + ". The NSS interoperability tests need python3,"
                + " the NSS libraries and the NSS tools certutil and pk12util.", e);
        }
        process.getOutputStream().close();
        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        }
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IllegalStateException(command[0] + " does not end");
        }
        if (process.exitValue() != 0) {
            throw new IllegalStateException(command[0] + " failed with " + process.exitValue() + ": " + lines);
        }
        return lines;
    }

    private static void importIdentity(String key, String nickname, TestPki.Identity identity) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry(nickname, identity.key, TestPki.PASSWORD, identity.chain);
        Path file = directory.resolve(nickname + "-" + key + ".p12");
        try (OutputStream out = Files.newOutputStream(file)) {
            store.store(out, TestPki.PASSWORD);
        }
        run("pk12util", "-i", file.toString(), "-d", "sql:" + database(key), "-W", new String(TestPki.PASSWORD),
            "-K", "");
    }

    /** The NSS process of one handshake. */
    private static final class Nss {
        private final Process process;
        private final BufferedReader output;

        Nss(Scenario scenario, List<String> arguments) throws IOException {
            List<String> command = new ArrayList<>(Arrays.asList(python, "-I", "-u", script().toString()));
            command.addAll(arguments);
            ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
            if (scenario.keyUpdate) {
                builder.environment().put("NSSPEER_KEYUPDATE", "1");
            }
            if (scenario.lossy()) {
                builder.environment().put("NSSPEER_RESEND", "1");
            }
            process = builder.start();
            output = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        }

        /** The port an NSS server listens on. */
        int port() throws IOException, InterruptedException {
            String line = output.readLine();
            if (line == null || !line.startsWith("LISTENING ")) {
                throw new IOException("NSS did not start: " + line + " " + result(5));
            }
            return Integer.parseInt(line.substring("LISTENING ".length()).trim());
        }

        /** Waits for the process to end and returns what it printed. */
        String result(int seconds) throws IOException, InterruptedException {
            if (!process.waitFor(seconds, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
            StringBuilder text = new StringBuilder();
            String line;
            while ((line = output.readLine()) != null) {
                text.append(text.length() == 0 ? "" : " / ").append(line);
            }
            return text.toString();
        }

        void stop() {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    // ---- this provider ------------------------------------------------------------------------

    /** A DTLS engine on a UDP socket. It loses the datagrams it is told to and keeps the others. */
    private static final class Udp implements AutoCloseable {
        final SSLEngine engine;
        final DatagramSocket socket;
        final List<byte[]> sent = new ArrayList<>();
        final List<byte[]> received = new ArrayList<>();
        /** Application data that has not been read yet, one entry per record. */
        final Deque<byte[]> messages = new ArrayDeque<>();
        /** Datagrams to lose, counted from 0 in each direction. */
        final Set<Integer> dropOut = new HashSet<>();
        final Set<Integer> dropIn = new HashSet<>();
        final List<String> dropped = new ArrayList<>();
        private SocketAddress peer;
        private boolean finished;
        private int outCount;
        private int inCount;

        Udp(SSLEngine engine, SocketAddress peer) throws IOException {
            this.engine = engine;
            this.socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
            this.peer = peer;
        }

        private void note(SSLEngineResult result) {
            if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                finished = true;
            }
        }

        private SSLEngineResult wrap(ByteBuffer source) throws IOException {
            ByteBuffer net = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
            SSLEngineResult result = engine.wrap(source, net);
            if (net.position() > 0) {
                byte[] data = Arrays.copyOf(net.array(), net.position());
                int index = outCount++;
                if (dropOut.contains(index)) {
                    dropped.add("out#" + index + " " + records(data));
                } else {
                    sent.add(data);
                    socket.send(new DatagramPacket(data, data.length, peer));
                }
            }
            note(result);
            return result;
        }

        private void unwrap(ByteBuffer input) throws IOException {
            ByteBuffer out = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
            SSLEngineResult result = engine.unwrap(input, out);
            if (out.position() > 0) {
                messages.add(Arrays.copyOf(out.array(), out.position()));
            }
            note(result);
        }

        /** Takes one datagram from the socket into the engine; false after the timeout. */
        private boolean receive(int timeoutMillis) throws IOException {
            byte[] buffer = new byte[65536];
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            socket.setSoTimeout(timeoutMillis);
            try {
                socket.receive(packet);
            } catch (SocketTimeoutException e) {
                return false;
            }
            if (peer == null) {
                peer = packet.getSocketAddress();
            }
            byte[] data = Arrays.copyOf(buffer, packet.getLength());
            int index = inCount++;
            if (dropIn.contains(index)) {
                dropped.add("in#" + index + " " + records(data));
                return true;
            }
            received.add(data);
            ByteBuffer input = ByteBuffer.wrap(data);
            int before;
            do {
                before = input.remaining();
                unwrap(input);
            } while (input.hasRemaining() && input.remaining() < before);
            return true;
        }

        /** Sends what the engine has ready: handshake flights, acknowledgements, tickets, alerts. */
        private void flush() throws IOException {
            while (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                SSLEngineResult result = wrap(EMPTY);
                if (result.bytesProduced() == 0 && result.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                    break;
                }
            }
        }

        void handshake(long timeoutMillis) throws IOException {
            engine.beginHandshake();
            long deadline = System.currentTimeMillis() + timeoutMillis;
            while (true) {
                HandshakeStatus status = engine.getHandshakeStatus();
                if (finished && (status == HandshakeStatus.NOT_HANDSHAKING || status == HandshakeStatus.FINISHED)) {
                    return;
                }
                if (System.currentTimeMillis() > deadline) {
                    throw new IOException("handshake timed out in " + status);
                }
                if (status == HandshakeStatus.NEED_TASK) {
                    Runnable task;
                    while ((task = engine.getDelegatedTask()) != null) {
                        task.run();
                    }
                } else if (status == HandshakeStatus.NEED_WRAP) {
                    wrap(EMPTY);
                } else if (status != HandshakeStatus.NEED_UNWRAP && status != HandshakeStatus.NOT_HANDSHAKING
                        && status != HandshakeStatus.FINISHED) {
                    // NEED_UNWRAP_AGAIN of Java 9 and later
                    unwrap(EMPTY);
                } else if (!receive(250) && engine.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP) {
                    // Nothing came: a wrap lets the engine run its retransmission timer.
                    SSLEngineResult result = wrap(EMPTY);
                    while (result.bytesProduced() > 0 && result.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                        result = wrap(EMPTY);
                    }
                }
            }
        }

        void write(String message) throws IOException {
            ByteBuffer source = ByteBuffer.wrap(message.getBytes(StandardCharsets.UTF_8));
            while (source.hasRemaining()) {
                SSLEngineResult result = wrap(source);
                if (result.bytesConsumed() == 0 && result.bytesProduced() == 0) {
                    throw new IOException("wrap made no progress: " + result);
                }
            }
        }

        /** The next application data record that arrives within the time, or null. */
        String read(long timeoutMillis) throws IOException {
            long deadline = System.currentTimeMillis() + timeoutMillis;
            while (messages.isEmpty()) {
                flush();
                if (System.currentTimeMillis() > deadline) {
                    return null;
                }
                receive(100);
            }
            return new String(messages.remove(), StandardCharsets.UTF_8);
        }

        /** Sends the message until it is answered: one sent before the peer has finished is lost. */
        String ask(String message, int attempts) throws IOException {
            for (int i = 0; i < attempts; i++) {
                write(message);
                String reply = read(attempts == 1 ? DATA_MILLIS : 1500);
                if (reply != null) {
                    return reply;
                }
            }
            throw new IOException("no reply to \"" + message + "\"");
        }

        /** Keeps the engine answering for a while: acknowledgements for tickets and the like. */
        void linger(long millis) throws IOException {
            long deadline = System.currentTimeMillis() + millis;
            while (System.currentTimeMillis() < deadline) {
                flush();
                receive(50);
            }
            flush();
        }

        @Override
        public void close() throws IOException {
            try {
                engine.closeOutbound();
                flush();
            } finally {
                socket.close();
            }
        }

        String wire() {
            return "sent " + datagrams(sent) + ", received " + datagrams(received)
                + (dropped.isEmpty() ? "" : ", lost " + dropped);
        }
    }

    /**
     * The records of a datagram: "p&lt;type&gt;e&lt;epoch&gt;" for one with the plain DTLS header and
     * "c&lt;n&gt;" for a DTLS 1.3 ciphertext, n being the two low bits of its epoch (2 handshake,
     * 3 application data, 0 the epoch after one KeyUpdate).
     */
    private static List<String> records(byte[] packet) {
        List<String> out = new ArrayList<>();
        int at = 0;
        while (at < packet.length) {
            int head = packet[at] & 0xff;
            if ((head & 0xe0) == 0x20) {
                out.add("c" + (head & 0x03));
                if ((head & 0x10) != 0 || (head & 0x04) == 0) {
                    // With a connection ID, which nobody uses here, or without length: the last record.
                    break;
                }
                int lengthAt = at + 1 + ((head & 0x08) != 0 ? 2 : 1);
                if (lengthAt + 2 > packet.length) {
                    break;
                }
                at = lengthAt + 2 + (((packet[lengthAt] & 0xff) << 8) | (packet[lengthAt + 1] & 0xff));
            } else {
                if (at + 13 > packet.length) {
                    break;
                }
                out.add("p" + head + "e" + (((packet[at + 3] & 0xff) << 8) | (packet[at + 4] & 0xff)));
                at += 13 + (((packet[at + 11] & 0xff) << 8) | (packet[at + 12] & 0xff));
            }
        }
        return out;
    }

    private static List<String> records(List<byte[]> datagrams) {
        List<String> out = new ArrayList<>();
        for (byte[] packet : datagrams) {
            out.addAll(records(packet));
        }
        return out;
    }

    /** The records and the size of every datagram. */
    private static String datagrams(List<byte[]> datagrams) {
        List<String> out = new ArrayList<>();
        for (byte[] packet : datagrams) {
            out.add(String.join(" ", records(packet)) + "(" + packet.length + ")");
        }
        return String.join(" | ", out);
    }

    /** What one handshake with NSS is to look like. */
    private static final class Scenario {
        String protocol = DTLS13;
        /** This provider keeps its default protocols, DTLS 1.3 and DTLS 1.2; only NSS is held to the protocol. */
        boolean defaultProtocols;
        /** Key type of the certificates. */
        String key = TestPki.EC;
        /** The groups of NSS as IANA numbers, or "default". */
        String nssGroups = "default";
        /** The groups of this provider as for the system property, or null for its defaults. */
        String groups;
        /** The only cipher suite of this provider, or null for its defaults. */
        String suite;
        boolean clientAuth;
        /** NSS sends a KeyUpdate after the first exchange of data; two more exchanges follow. */
        boolean keyUpdate;
        final Set<Integer> dropOut = new HashSet<>();
        final Set<Integer> dropIn = new HashSet<>();

        Scenario protocol(String value) {
            protocol = value;
            return this;
        }

        Scenario defaultProtocols() {
            defaultProtocols = true;
            return this;
        }

        Scenario key(String value) {
            key = value;
            return this;
        }

        Scenario nssGroups(String value) {
            nssGroups = value;
            return this;
        }

        Scenario groups(String value) {
            groups = value;
            return this;
        }

        Scenario suite(String value) {
            suite = value;
            return this;
        }

        Scenario clientAuth() {
            clientAuth = true;
            return this;
        }

        Scenario keyUpdate() {
            keyUpdate = true;
            return this;
        }

        /** Loses a datagram this provider sends; they are counted from 0. */
        Scenario loseOutbound(int index) {
            dropOut.add(index);
            return this;
        }

        /** Loses a datagram NSS sent; they are counted from 0. */
        Scenario loseInbound(int index) {
            dropIn.add(index);
            return this;
        }

        boolean lossy() {
            return !dropOut.isEmpty() || !dropIn.isEmpty();
        }

        int exchanges() {
            return keyUpdate ? 3 : 1;
        }

        /** The only version NSS is to negotiate. */
        String nssVersion() {
            return protocol.equals(DTLS13) ? NSS_DTLS13 : NSS_DTLS12;
        }
    }

    /** What came of a handshake. */
    private static final class Outcome {
        final String direction;
        String protocol;
        String cipherSuite;
        /** The peer as this provider saw it, or null without a certificate. */
        String peer;
        /** The application data this provider received, in order. */
        final List<String> messages = new ArrayList<>();
        /** The line NSS printed at its end. */
        String nss;
        HelloTrace trace;
        List<String> dropped;
        List<String> sentRecords;
        List<String> receivedRecords;
        String wire;

        Outcome(String direction) {
            this.direction = direction;
        }

        void take(Udp udp, boolean client) {
            SSLSession session = udp.engine.getSession();
            protocol = session.getProtocol();
            cipherSuite = session.getCipherSuite();
            try {
                peer = session.getPeerPrincipal().getName();
            } catch (SSLPeerUnverifiedException e) {
                peer = null;
            }
            trace = HelloTrace.ofDatagrams(client ? udp.sent : udp.received, client ? udp.received : udp.sent);
            dropped = new ArrayList<>(udp.dropped);
            sentRecords = records(udp.sent);
            receivedRecords = records(udp.received);
            wire = udp.wire();
        }

        /** A field of the line of NSS, such as "group". */
        String nss(String name) {
            Matcher matcher = Pattern.compile("(?:^| )" + name + "=(\"[^\"]*\"|'[^']*'|\\S+)").matcher(nss);
            assertTrue("NSS reports no " + name + ": " + nss, matcher.find());
            String value = matcher.group(1);
            boolean quoted = value.startsWith("\"") || value.startsWith("'");
            return quoted ? value.substring(1, value.length() - 1) : value;
        }

        @Override
        public String toString() {
            return direction + ": " + protocol + " " + cipherSuite + (peer == null ? "" : " peer=\"" + peer + "\"")
                + " data=" + messages + " | NSS: " + nss;
        }
    }

    private static SSLEngine engine(SSLContext context, boolean client, Scenario scenario) {
        // Only an engine of this provider reads the system property at this point.
        String before = System.getProperty(HiTlsNamedGroup.PROPERTY);
        SSLEngine engine;
        try {
            if (scenario.groups != null) {
                System.setProperty(HiTlsNamedGroup.PROPERTY, scenario.groups);
            }
            engine = client ? context.createSSLEngine("localhost", 4433) : context.createSSLEngine();
        } finally {
            if (before == null) {
                System.clearProperty(HiTlsNamedGroup.PROPERTY);
            } else {
                System.setProperty(HiTlsNamedGroup.PROPERTY, before);
            }
        }
        engine.setUseClientMode(client);
        if (!scenario.defaultProtocols) {
            engine.setEnabledProtocols(new String[] {scenario.protocol});
        }
        if (scenario.suite != null) {
            engine.setEnabledCipherSuites(new String[] {scenario.suite});
        }
        if (client) {
            SSLParameters parameters = engine.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            engine.setSSLParameters(parameters);
        } else {
            engine.setNeedClientAuth(scenario.clientAuth);
        }
        return engine;
    }

    /** NSS is the client and this provider the server. NSS sends data, which is echoed. */
    private Outcome nssClient(Scenario scenario) throws Exception {
        Outcome outcome = new Outcome("NSS client -> HITLS4J server");
        SSLContext context = TestPki.hitlsContext("DTLS", TestPki.keyManagers(TestPki.server(scenario.key)),
            TestPki.trustRoot());
        try (Udp udp = new Udp(engine(context, false, scenario), null)) {
            udp.dropOut.addAll(scenario.dropOut);
            udp.dropIn.addAll(scenario.dropIn);
            List<String> arguments = new ArrayList<>(Arrays.asList("client", database(scenario.key).toString(),
                String.valueOf(udp.socket.getLocalPort()), "localhost", scenario.nssVersion(), scenario.nssVersion(),
                scenario.nssGroups));
            if (scenario.clientAuth) {
                arguments.add("client");
            }
            Nss nss = new Nss(scenario, arguments);
            try {
                udp.handshake(HANDSHAKE_MILLIS);
                for (int i = 0; i < scenario.exchanges(); i++) {
                    String message = udp.read(DATA_MILLIS);
                    if (message == null) {
                        throw new IOException("no application data");
                    }
                    outcome.messages.add(message);
                    udp.write("echo " + message);
                }
                udp.linger(600);
                outcome.nss = nss.result(30);
            } catch (IOException | RuntimeException e) {
                throw new AssertionError(test.getMethodName() + ", " + outcome.direction + ": " + e + " | NSS: "
                    + nss.result(3) + " | " + udp.wire(), e);
            } finally {
                nss.stop();
            }
            outcome.take(udp, false);
        }
        List<String> expected = new ArrayList<>(Arrays.asList("ping from nss"));
        String reported = "reply='echo ping from nss'";
        if (scenario.keyUpdate) {
            expected.addAll(Arrays.asList("ping 2 from nss", "ping 3 from nss"));
            reported += " key-update=sent reply2='echo ping 2 from nss' reply3='echo ping 3 from nss'";
        }
        check(scenario, outcome, expected, reported);
        assertTrue(outcome.toString(), outcome.nss("peer").startsWith(SERVER));
        if (scenario.clientAuth) {
            assertNotNull(outcome.toString(), outcome.peer);
            assertTrue(outcome.toString(), outcome.peer.startsWith(CLIENT));
        }
        return outcome;
    }

    /** This provider is the client and NSS the server. The client sends data, which NSS echoes. */
    private Outcome nssServer(Scenario scenario) throws Exception {
        Outcome outcome = new Outcome("HITLS4J client -> NSS server");
        List<String> arguments = new ArrayList<>(Arrays.asList("server", database(scenario.key).toString(), "server",
            scenario.nssVersion(), scenario.nssVersion(), scenario.nssGroups));
        if (scenario.clientAuth) {
            arguments.add("require-client-auth");
        }
        Nss nss = new Nss(scenario, arguments);
        try {
            SocketAddress address = new InetSocketAddress(InetAddress.getLoopbackAddress(), nss.port());
            SSLContext context = TestPki.hitlsContext("DTLS",
                scenario.clientAuth ? TestPki.keyManagers(TestPki.client(scenario.key)) : null, TestPki.trustRoot());
            try (Udp udp = new Udp(engine(context, true, scenario), address)) {
                udp.dropOut.addAll(scenario.dropOut);
                udp.dropIn.addAll(scenario.dropIn);
                try {
                    udp.handshake(HANDSHAKE_MILLIS);
                    outcome.messages.add(udp.ask("ping from hitls4j", scenario.lossy() ? 8 : 1));
                    if (scenario.keyUpdate) {
                        // NSS sends its KeyUpdate after the first answer; the engine takes it while it waits.
                        udp.linger(500);
                        outcome.messages.add(udp.ask("ping 2 from hitls4j", 1));
                        udp.linger(300);
                        outcome.messages.add(udp.ask("ping 3 from hitls4j", 1));
                    }
                    udp.linger(300);
                } catch (IOException | RuntimeException e) {
                    throw new AssertionError(test.getMethodName() + ", " + outcome.direction + ": " + e + " | NSS: "
                        + nss.result(3) + " | " + udp.wire(), e);
                }
                outcome.take(udp, true);
            }
            outcome.nss = nss.result(30);
        } finally {
            nss.stop();
        }
        List<String> expected = new ArrayList<>(Arrays.asList("echo ping from hitls4j"));
        String reported = "got='ping from hitls4j'";
        if (scenario.keyUpdate) {
            expected.addAll(Arrays.asList("echo ping 2 from hitls4j", "echo ping 3 from hitls4j"));
            reported += " key-update=sent got2='ping 2 from hitls4j' got3='ping 3 from hitls4j'";
        }
        check(scenario, outcome, expected, reported);
        assertNotNull(outcome.toString(), outcome.peer);
        assertTrue(outcome.toString(), outcome.peer.startsWith(SERVER));
        assertTrue(outcome.toString(), outcome.nss("peer").startsWith(scenario.clientAuth ? CLIENT : "-"));
        return outcome;
    }

    /** Both sides have to agree on what was negotiated, and the data has to have arrived. */
    private void check(Scenario scenario, Outcome outcome, List<String> messages, String reported) {
        String label = test.getMethodName() + ", " + outcome;
        System.out.println("[" + test.getMethodName() + "] " + outcome.direction + ": " + outcome.protocol + " "
            + outcome.cipherSuite + ", group " + group(outcome)
            + (outcome.dropped.isEmpty() ? "" : ", lost " + outcome.dropped) + " | NSS: " + outcome.nss);
        if (TRACE) {
            System.out.println("    " + outcome.wire);
            System.out.println("    ClientHello " + outcome.trace.clientHellos + ", from the server "
                + outcome.trace.serverHellos + ", HelloVerifyRequest " + outcome.trace.helloVerifyRequests);
        }
        assertTrue(label, outcome.nss.startsWith("OK "));
        assertEquals(label, scenario.protocol, outcome.protocol);
        assertEquals(label, scenario.protocol, outcome.nss("version"));
        assertEquals(label, String.format("0x%04x", HiTlsCipherSuite.forName(outcome.cipherSuite).id),
            outcome.nss("cipher"));
        if (scenario.suite != null) {
            assertEquals(label, scenario.suite, outcome.cipherSuite);
        }
        assertEquals(label, outcome.trace.group(), outcome.nss("group"));
        assertEquals(label, messages, outcome.messages);
        assertTrue(label, outcome.nss.endsWith(reported));
        if (scenario.lossy()) {
            assertFalse(label + ": no datagram was lost", outcome.dropped.isEmpty());
        }
    }

    private static String group(Outcome outcome) {
        return outcome.trace.group() + (outcome.trace.retried() ? " after HelloRetryRequest" : "");
    }

    private static boolean hybridByDefault() {
        String[] defaults = HiTlsNamedGroup.defaultNames(true);
        return defaults.length > 0 && defaults[0].equals(HYBRID);
    }

    // ---- DTLS 1.3, NSS as the client ----------------------------------------------------------

    @Test
    public void nssClientWithDefaults() throws Exception {
        Outcome outcome = nssClient(new Scenario());
        // The server asks for a cookie first; NSS sent a key share for x25519 from the start.
        assertTrue(outcome.toString(), outcome.trace.retried());
        assertEquals(outcome.toString(), 2, outcome.trace.clientHellos.size());
        assertEquals(outcome.toString(), Collections.singletonList("x25519"), outcome.trace.clientHellos.get(0).keyShares);
        assertEquals(outcome.toString(), "x25519", outcome.trace.group());
        assertTrue(outcome.toString(), outcome.nss("peer-signature").startsWith("ecdsa_"));
    }

    @Test
    public void nssClientWithOneCurve() throws Exception {
        String[][] curves = {{"23", "secp256r1"}, {"24", "secp384r1"}, {"25", "secp521r1"}};
        for (String[] curve : curves) {
            Outcome outcome = nssClient(new Scenario().nssGroups(curve[0]));
            assertEquals(outcome.toString(), curve[1], outcome.trace.group());
        }
    }

    @Test
    public void nssClientWithRsaServerCertificate() throws Exception {
        Outcome outcome = nssClient(new Scenario().key(TestPki.RSA));
        assertTrue(outcome.toString(), outcome.nss("peer-signature").startsWith("rsa_pss_rsae_"));
    }

    @Test
    public void nssClientWithCertificate() throws Exception {
        nssClient(new Scenario().clientAuth());
        nssClient(new Scenario().key(TestPki.RSA).clientAuth());
    }

    @Test
    public void nssClientWithEachCipherSuite() throws Exception {
        for (String suite : SUITES_13) {
            nssClient(new Scenario().suite(suite));
        }
    }

    /** NSS sends a key share for x25519 only; a server with other groups names one in its HelloRetryRequest. */
    @Test
    public void groupsOfTheServerDecideForNssClient() throws Exception {
        String[][] cases = {{"secp384r1", "secp384r1"}, {"ffdhe3072", "ffdhe3072"}, {"ffdhe2048,x25519", "ffdhe2048"},
            {"secp521r1,x25519", "x25519"}};
        for (String[] groups : cases) {
            Outcome outcome = nssClient(new Scenario().groups(groups[0]));
            assertEquals(outcome.toString(), groups[1], outcome.trace.group());
            assertEquals(outcome.toString(), groups[1], outcome.nss("group"));
        }
    }

    // ---- DTLS 1.3, NSS as the server ----------------------------------------------------------

    @Test
    public void nssServerWithDefaults() throws Exception {
        Outcome outcome = nssServer(new Scenario());
        // NSS has no hybrid group and takes the x25519 key share that comes along with the hybrid one.
        assertFalse(outcome.toString(), outcome.trace.retried());
        List<String> shares = outcome.trace.clientHellos.get(0).keyShares;
        if (hybridByDefault()) {
            assertEquals(outcome.toString(), Arrays.asList(HYBRID, "x25519"), shares);
        }
        assertEquals(outcome.toString(), "x25519", outcome.trace.group());
    }

    /** NSS answers key shares it has no use for with a HelloRetryRequest. */
    @Test
    public void nssServerWithOneCurve() throws Exception {
        String[][] curves = {{"23", "secp256r1"}, {"24", "secp384r1"}, {"25", "secp521r1"}};
        for (String[] curve : curves) {
            Outcome outcome = nssServer(new Scenario().nssGroups(curve[0]));
            assertTrue(outcome.toString(), outcome.trace.retried());
            assertEquals(outcome.toString(), curve[1], outcome.trace.group());
        }
    }

    @Test
    public void nssServerWithRsaCertificate() throws Exception {
        nssServer(new Scenario().key(TestPki.RSA));
    }

    @Test
    public void nssServerAsksForCertificate() throws Exception {
        Outcome ecdsa = nssServer(new Scenario().clientAuth());
        assertTrue(ecdsa.toString(), ecdsa.nss("peer-signature").startsWith("ecdsa_"));
        Outcome rsa = nssServer(new Scenario().key(TestPki.RSA).clientAuth());
        assertTrue(rsa.toString(), rsa.nss("peer-signature").startsWith("rsa_pss_rsae_"));
    }

    @Test
    public void nssServerWithEachCipherSuite() throws Exception {
        for (String suite : SUITES_13) {
            nssServer(new Scenario().suite(suite));
        }
    }

    @Test
    public void groupsOfTheClientDecideForNssServer() throws Exception {
        Outcome curve = nssServer(new Scenario().groups("secp521r1"));
        assertFalse(curve.toString(), curve.trace.retried());
        assertEquals(curve.toString(), "secp521r1", curve.trace.group());

        Outcome finiteField = nssServer(new Scenario().groups("ffdhe3072"));
        assertFalse(finiteField.toString(), finiteField.trace.retried());
        assertEquals(finiteField.toString(), "ffdhe3072", finiteField.trace.group());

        if (Arrays.asList(HiTlsNamedGroup.supportedNames(true)).contains(HYBRID)) {
            // The only key share is the hybrid one, which NSS does not know.
            Outcome retried = nssServer(new Scenario().groups(HYBRID + ",ffdhe2048"));
            assertTrue(retried.toString(), retried.trace.retried());
            assertEquals(retried.toString(), "ffdhe2048", retried.trace.group());
        }
    }

    // ---- DTLS 1.2 -----------------------------------------------------------------------------

    @Test
    public void dtls12WithNssClient() throws Exception {
        Outcome outcome = nssClient(new Scenario().protocol(DTLS12));
        assertEquals(outcome.toString(), 1, outcome.trace.helloVerifyRequests);
        nssClient(new Scenario().protocol(DTLS12).key(TestPki.RSA).clientAuth());
    }

    @Test
    public void dtls12WithNssServer() throws Exception {
        nssServer(new Scenario().protocol(DTLS12));
        nssServer(new Scenario().protocol(DTLS12).key(TestPki.RSA).clientAuth());
    }

    /** The side of this provider offers DTLS 1.3 as well and has to settle for what NSS has. */
    @Test
    public void dtls12WithDefaultProtocols() throws Exception {
        Outcome server = nssClient(new Scenario().protocol(DTLS12).defaultProtocols());
        assertEquals(server.toString(), 1, server.trace.helloVerifyRequests);
        nssServer(new Scenario().protocol(DTLS12).defaultProtocols());
    }

    @Test
    public void dtls12GroupsOfTheServerDecideForNssClient() throws Exception {
        Outcome outcome = nssClient(new Scenario().protocol(DTLS12).key(TestPki.RSA).groups("secp384r1,secp256r1"));
        assertEquals(outcome.toString(), "secp384r1", outcome.trace.group());
    }

    /**
     * NSS sends its ClientHello again and has to be asked for the cookie once more, by a server
     * with DTLS 1.2 alone and by one that has DTLS 1.3 as well.
     */
    @Test
    public void dtls12LossOfHelloVerifyRequest() throws Exception {
        Outcome outcome = nssClient(new Scenario().protocol(DTLS12).loseOutbound(0));
        assertEquals(outcome.toString(), 1, outcome.trace.helloVerifyRequests);
        outcome = nssClient(new Scenario().protocol(DTLS12).defaultProtocols().loseOutbound(0));
        assertEquals(outcome.toString(), 1, outcome.trace.helloVerifyRequests);
    }

    /**
     * The server has finished when its last flight is lost. NSS sends its Finished again and has to get
     * that flight once more: DTLS 1.2 has no other acknowledgement for it.
     */
    @Test
    public void dtls12LossOfLastFlight() throws Exception {
        nssClient(new Scenario().protocol(DTLS12).loseOutbound(2));
        nssClient(new Scenario().protocol(DTLS12).defaultProtocols().loseOutbound(2));
    }

    // ---- loss ---------------------------------------------------------------------------------
    // The numbers are positions in the usual order of the datagrams of a handshake; what was lost
    // is printed. Either side has to bring the handshake to its end with its retransmissions.

    @Test
    public void lossOfClientHello() throws Exception {
        nssServer(new Scenario().loseOutbound(0));
    }

    @Test
    public void lossOfServerHelloOfNss() throws Exception {
        nssServer(new Scenario().loseInbound(0));
    }

    @Test
    public void lossOfSecondDatagramOfNssServer() throws Exception {
        nssServer(new Scenario().loseInbound(1));
    }

    @Test
    public void lossOfClientFinished() throws Exception {
        nssServer(new Scenario().loseOutbound(1));
    }

    @Test
    public void lossWithinClientFlight() throws Exception {
        nssServer(new Scenario().key(TestPki.RSA).clientAuth().loseOutbound(2));
    }

    @Test
    public void lossOfHelloRetryRequest() throws Exception {
        nssClient(new Scenario().loseOutbound(0));
    }

    @Test
    public void lossOfServerHello() throws Exception {
        nssClient(new Scenario().loseOutbound(1));
    }

    @Test
    public void lossOfAcknowledgementForFinishedOfNss() throws Exception {
        nssClient(new Scenario().loseOutbound(2));
    }

    @Test
    public void lossWithinServerFlight() throws Exception {
        nssClient(new Scenario().key(TestPki.RSA).loseOutbound(2));
    }

    @Test
    public void lossOfSecondClientHelloOfNss() throws Exception {
        nssClient(new Scenario().loseInbound(1));
    }

    @Test
    public void lossOfFinishedOfNss() throws Exception {
        nssClient(new Scenario().loseInbound(2));
    }

    @Test
    public void lossWithinClientFlightOfNss() throws Exception {
        nssClient(new Scenario().key(TestPki.RSA).clientAuth().loseInbound(3));
    }

    // ---- KeyUpdate ----------------------------------------------------------------------------

    @Test
    public void keyUpdateOfNssClient() throws Exception {
        Outcome outcome = nssClient(new Scenario().keyUpdate());
        // Records of the epoch after the KeyUpdate arrived and were read.
        assertTrue(outcome.wire, outcome.receivedRecords.contains("c0"));
    }

    @Test
    public void keyUpdateOfNssServer() throws Exception {
        Outcome outcome = nssServer(new Scenario().keyUpdate());
        assertTrue(outcome.wire, outcome.receivedRecords.contains("c0"));
        // NSS asked for a KeyUpdate in return.
        assertTrue(outcome.wire, outcome.sentRecords.contains("c0"));
    }
}
