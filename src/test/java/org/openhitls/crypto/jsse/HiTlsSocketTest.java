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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.openhitls.crypto.jce.provider.HiTls4jProvider;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLProtocolException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

/** {@code SSLSocket} and {@code SSLServerSocket} over loopback TCP. */
public class HiTlsSocketTest extends BaseTest {
    private static final String TLS13 = "TLSv1.3";
    private static final String TLS12 = "TLSv1.2";
    private static final int TIMEOUT = 20_000;

    /** Configures a freshly created server socket. */
    interface ServerSetup {
        void apply(SSLServerSocket listener) throws Exception;
    }

    /** Accepts connections and echoes whatever arrives until the client closes. */
    static final class EchoServer implements AutoCloseable {
        final SSLServerSocket listener;
        final BlockingQueue<SSLSession> sessions = new LinkedBlockingQueue<>();
        final BlockingQueue<Throwable> failures = new LinkedBlockingQueue<>();
        final BlockingQueue<SSLSocket> accepted = new LinkedBlockingQueue<>();
        private volatile boolean closed;

        EchoServer(SSLContext context, ServerSetup setup) throws Exception {
            listener = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
            if (setup != null) {
                setup.apply(listener);
            }
            Thread acceptor = new Thread(() -> {
                while (!closed) {
                    final SSLSocket socket;
                    try {
                        socket = (SSLSocket) listener.accept();
                    } catch (IOException e) {
                        if (!closed) {
                            failures.add(e);
                        }
                        return;
                    }
                    Thread worker = new Thread(() -> serve(socket), "echo-worker");
                    worker.setDaemon(true);
                    worker.start();
                }
            }, "echo-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        private void serve(SSLSocket socket) {
            try {
                socket.setSoTimeout(TIMEOUT);
                socket.startHandshake();
                accepted.add(socket);
                sessions.add(socket.getSession());
                InputStream in = socket.getInputStream();
                OutputStream out = socket.getOutputStream();
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) >= 0) {
                    out.write(buffer, 0, read);
                    out.flush();
                }
            } catch (Throwable e) {
                failures.add(e);
            } finally {
                try {
                    socket.close();
                } catch (IOException e) {
                    // ignore
                }
            }
        }

        int port() {
            return listener.getLocalPort();
        }

        SSLSession awaitSession() throws InterruptedException {
            SSLSession session = sessions.poll(TIMEOUT, TimeUnit.MILLISECONDS);
            if (session == null) {
                throw new AssertionError("No connection was established; failures: " + failures);
            }
            return session;
        }

        Throwable awaitFailure() throws InterruptedException {
            Throwable failure = failures.poll(TIMEOUT, TimeUnit.MILLISECONDS);
            if (failure == null) {
                throw new AssertionError("The server did not fail");
            }
            return failure;
        }

        @Override
        public void close() throws IOException {
            closed = true;
            listener.close();
        }
    }

    private static SSLContext serverContext(TestPki.Identity... identities) {
        return TestPki.hitlsContext("TLS", TestPki.keyManagers(identities), TestPki.trustRoot());
    }

    private static SSLContext clientContext(TestPki.Identity... identities) {
        KeyManager[] keyManagers = identities.length == 0 ? null : TestPki.keyManagers(identities);
        return TestPki.hitlsContext("TLS", keyManagers, TestPki.trustRoot());
    }

    private static byte[] random(int length, long seed) {
        byte[] data = new byte[length];
        new Random(seed).nextBytes(data);
        return data;
    }

    /** Writes {@code data} and reads the echo; a second thread drains so that neither side blocks. */
    static void assertEcho(Socket socket, final byte[] data) throws Exception {
        final OutputStream out = socket.getOutputStream();
        final AtomicReference<Throwable> writeFailure = new AtomicReference<>();
        Thread writer = new Thread(() -> {
            try {
                out.write(data);
                out.flush();
            } catch (Throwable e) {
                writeFailure.set(e);
            }
        }, "echo-writer");
        writer.setDaemon(true);
        writer.start();
        byte[] received = new byte[data.length];
        new DataInputStream(socket.getInputStream()).readFully(received);
        writer.join(TIMEOUT);
        assertNull(writeFailure.get());
        assertArrayEquals(data, received);
    }

    private static boolean hasCause(Throwable error, Class<? extends Throwable> type) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (type.isInstance(t)) {
                return true;
            }
        }
        return false;
    }

    // ---- basic operation ---------------------------------------------------------------------

    @Test(timeout = 60_000)
    public void echoOverTls13AndTls12() throws Exception {
        for (final String protocol : new String[] {TLS13, TLS12}) {
            try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
                SSLSocketFactory factory = clientContext().getSocketFactory();
                try (SSLSocket socket = (SSLSocket) factory.createSocket("localhost", server.port())) {
                    socket.setSoTimeout(TIMEOUT);
                    socket.setEnabledProtocols(new String[] {protocol});
                    assertTrue(socket.getUseClientMode());
                    final CountDownLatch notified = new CountDownLatch(1);
                    final AtomicReference<HandshakeCompletedEvent> event = new AtomicReference<>();
                    socket.addHandshakeCompletedListener(e -> {
                        event.set(e);
                        notified.countDown();
                    });
                    socket.startHandshake();
                    assertTrue(notified.await(TIMEOUT, TimeUnit.MILLISECONDS));
                    assertSame(socket, event.get().getSocket());
                    assertEquals(protocol, event.get().getSession().getProtocol());

                    SSLSession session = socket.getSession();
                    assertEquals(protocol, session.getProtocol());
                    assertTrue(session.isValid());
                    assertEquals("localhost", session.getPeerHost());
                    assertEquals(server.port(), session.getPeerPort());
                    assertArrayEquals(TestPki.server(TestPki.EC).chain, session.getPeerCertificates());
                    assertNull(socket.getHandshakeSession());
                    // a second call changes nothing
                    socket.startHandshake();

                    assertEcho(socket, random(1, 1));
                    assertEcho(socket, random(1000, 2));
                    assertEcho(socket, random(300_000, 3));
                    socket.getOutputStream().write('x');
                    assertEquals('x', socket.getInputStream().read());

                    SSLSession serverSession = server.awaitSession();
                    assertEquals(protocol, serverSession.getProtocol());
                    assertEquals(session.getCipherSuite(), serverSession.getCipherSuite());
                    try {
                        serverSession.getPeerCertificates();
                        fail("the client did not authenticate");
                    } catch (SSLPeerUnverifiedException e) {
                        // expected
                    }
                }
                // The server saw an orderly end of stream.
                assertTrue(server.failures.toString(), server.failures.isEmpty());
            }
        }
    }

    @Test(timeout = 60_000)
    public void implicitHandshakeOnFirstIo() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.RSA)), null)) {
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), server.port())) {
                socket.setSoTimeout(TIMEOUT);
                socket.getOutputStream().write("ping".getBytes("US-ASCII"));
                byte[] answer = new byte[4];
                new DataInputStream(socket.getInputStream()).readFully(answer);
                assertEquals("ping", new String(answer, "US-ASCII"));
                assertEquals(TLS13, socket.getSession().getProtocol());
            }
        }
    }

    @Test(timeout = 60_000)
    public void unconnectedSocketAndExplicitConnect() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory().createSocket()) {
                assertFalse(socket.isConnected());
                try {
                    socket.getOutputStream();
                    fail("not connected");
                } catch (SocketException e) {
                    // expected
                }
                socket.connect(new InetSocketAddress("localhost", server.port()), TIMEOUT);
                socket.setSoTimeout(TIMEOUT);
                SSLParameters parameters = socket.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                socket.setSSLParameters(parameters);
                assertEcho(socket, random(5000, 4));
                assertEquals("localhost", socket.getSession().getPeerHost());
            }
        }
    }

    @Test(timeout = 60_000)
    public void layeredOverExistingSocket() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
            Socket plain = new Socket(InetAddress.getLoopbackAddress(), server.port());
            SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                .createSocket(plain, "localhost", server.port(), true);
            socket.setSoTimeout(TIMEOUT);
            assertTrue(socket.isConnected());
            assertEquals(plain.getPort(), socket.getPort());
            assertEquals(plain.getLocalPort(), socket.getLocalPort());
            assertEquals(plain.getInetAddress(), socket.getInetAddress());
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
            assertEcho(socket, random(20_000, 5));
            assertEquals("localhost", socket.getSession().getPeerHost());
            socket.close();
            assertTrue(socket.isClosed());
            assertTrue(plain.isClosed());

            // autoClose false leaves the underlying socket open
            Socket kept = new Socket(InetAddress.getLoopbackAddress(), server.port());
            SSLSocket layered = (SSLSocket) clientContext().getSocketFactory()
                .createSocket(kept, "localhost", server.port(), false);
            layered.setSoTimeout(TIMEOUT);
            assertEcho(layered, random(100, 6));
            layered.close();
            assertFalse(kept.isClosed());
            kept.close();
        }
    }

    @Test(timeout = 60_000)
    public void serverSocketLayeredOverAcceptedSocketWithConsumedBytes() throws Exception {
        final SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
        try (ServerSocket plainListener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            final AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread serverThread = new Thread(() -> {
                try (Socket plain = plainListener.accept()) {
                    // Peek at the first bytes of the ClientHello, as a protocol sniffing server would.
                    byte[] head = new byte[5];
                    new DataInputStream(plain.getInputStream()).readFully(head);
                    SSLSocket socket = (SSLSocket) serverContext.getSocketFactory()
                        .createSocket(plain, new ByteArrayInputStream(head), true);
                    assertFalse(socket.getUseClientMode());
                    socket.setSoTimeout(TIMEOUT);
                    InputStream in = socket.getInputStream();
                    OutputStream out = socket.getOutputStream();
                    byte[] buffer = new byte[4096];
                    int read;
                    while ((read = in.read(buffer)) >= 0) {
                        out.write(buffer, 0, read);
                    }
                    socket.close();
                } catch (Throwable e) {
                    failure.set(e);
                }
            }, "layered-server");
            serverThread.setDaemon(true);
            serverThread.start();

            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket("localhost", plainListener.getLocalPort())) {
                socket.setSoTimeout(TIMEOUT);
                assertEcho(socket, random(10_000, 7));
            }
            serverThread.join(TIMEOUT);
            assertNull(failure.get());
        }
    }

    // ---- authentication ----------------------------------------------------------------------

    @Test(timeout = 60_000)
    public void clientAuthentication() throws Exception {
        for (final String protocol : new String[] {TLS13, TLS12}) {
            ServerSetup needClientAuth = listener -> {
                listener.setNeedClientAuth(true);
                listener.setEnabledProtocols(new String[] {protocol});
            };
            try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), needClientAuth)) {
                assertTrue(server.listener.getNeedClientAuth());
                assertArrayEquals(new String[] {protocol}, server.listener.getEnabledProtocols());
                TestPki.Identity identity = TestPki.client(TestPki.RSA);
                try (SSLSocket socket = (SSLSocket) clientContext(identity).getSocketFactory()
                        .createSocket("localhost", server.port())) {
                    socket.setSoTimeout(TIMEOUT);
                    assertEcho(socket, random(100, 8));
                    assertEquals(protocol, socket.getSession().getProtocol());
                    assertArrayEquals(identity.chain, socket.getSession().getLocalCertificates());
                    SSLSession serverSession = server.awaitSession();
                    assertArrayEquals(identity.chain, serverSession.getPeerCertificates());
                    assertTrue(server.accepted.take().getNeedClientAuth());
                }

                // without a certificate the server gives up
                try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                        .createSocket("localhost", server.port())) {
                    socket.setSoTimeout(TIMEOUT);
                    try {
                        socket.startHandshake();
                        socket.getOutputStream().write(1);
                        socket.getInputStream().read();
                        fail("the server requires a certificate");
                    } catch (IOException e) {
                        // expected: either the handshake or the first read reports the alert
                    }
                }
                assertTrue(server.awaitFailure() instanceof SSLHandshakeException);
            }
        }
    }

    @Test(timeout = 60_000)
    public void untrustedServerFailsTheHandshake() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.untrustedServer()), null)) {
            SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                .createSocket("localhost", server.port());
            socket.setSoTimeout(TIMEOUT);
            try {
                socket.startHandshake();
                fail("the server certificate is not trusted");
            } catch (SSLHandshakeException e) {
                assertTrue(e.toString(), hasCause(e, CertificateException.class));
            }
            assertTrue(socket.isClosed());
            // getSession on a failed connection yields the invalid session
            assertEquals("SSL_NULL_WITH_NULL_NULL", socket.getSession().getCipherSuite());
            assertFalse(socket.getSession().isValid());
            Throwable atServer = server.awaitFailure();
            assertTrue(atServer.toString(), atServer.getMessage().contains("unknown_ca"));
        }
    }

    @Test(timeout = 60_000)
    public void endpointIdentificationFailure() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
            Socket plain = new Socket(InetAddress.getLoopbackAddress(), server.port());
            SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                .createSocket(plain, "wrong.example.org", server.port(), true);
            socket.setSoTimeout(TIMEOUT);
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
            try {
                socket.startHandshake();
                fail("the certificate is for another host");
            } catch (SSLHandshakeException e) {
                assertTrue(e.toString(), hasCause(e, CertificateException.class));
            }
            assertTrue(plain.isClosed());
            server.awaitFailure();
        }
    }

    // ---- ALPN --------------------------------------------------------------------------------

    @Test(timeout = 60_000)
    public void applicationProtocol() throws Exception {
        ServerSetup alpn = listener -> {
            SSLParameters parameters = listener.getSSLParameters();
            PlatformApi.setApplicationProtocols(parameters, new String[] {"h2", "http/1.1"});
            listener.setSSLParameters(parameters);
        };
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), alpn)) {
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket("localhost", server.port())) {
                socket.setSoTimeout(TIMEOUT);
                SSLParameters parameters = socket.getSSLParameters();
                PlatformApi.setApplicationProtocols(parameters, new String[] {"http/1.1", "h2"});
                socket.setSSLParameters(parameters);
                assertNull(((HiTlsSocket) socket).getApplicationProtocol());
                socket.startHandshake();
                assertEquals("h2", ((HiTlsSocket) socket).getApplicationProtocol());
                assertEcho(socket, random(10, 9));
                server.awaitSession();
                assertEquals("h2", ((HiTlsSocket) server.accepted.take()).getApplicationProtocol());
            }
        }
    }

    // ---- timeouts and close ------------------------------------------------------------------

    @Test(timeout = 60_000)
    public void readTimeoutLeavesTheConnectionUsable() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket("localhost", server.port())) {
                socket.setSoTimeout(TIMEOUT);
                socket.startHandshake();
                socket.setSoTimeout(200);
                assertEquals(200, socket.getSoTimeout());
                try {
                    socket.getInputStream().read();
                    fail("nothing was sent");
                } catch (SocketTimeoutException e) {
                    // expected
                }
                socket.setSoTimeout(TIMEOUT);
                assertEcho(socket, random(2000, 10));
            }
        }
    }

    @Test(timeout = 60_000)
    public void handshakeTimeoutAgainstSilentPeer() throws Exception {
        try (ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket("localhost", silent.getLocalPort())) {
                socket.setSoTimeout(300);
                try {
                    socket.startHandshake();
                    fail("the peer never answers");
                } catch (SocketTimeoutException e) {
                    // expected
                }
            }
        }
    }

    @Test(timeout = 60_000)
    public void peerClosingEndsTheStream() throws Exception {
        final SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
        try (SSLServerSocket listener = (SSLServerSocket) serverContext.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            final AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread serverThread = new Thread(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(TIMEOUT);
                    socket.getOutputStream().write("bye".getBytes("US-ASCII"));
                } catch (Throwable e) {
                    failure.set(e);
                }
            }, "closing-server");
            serverThread.setDaemon(true);
            serverThread.start();
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket("localhost", listener.getLocalPort())) {
                socket.setSoTimeout(TIMEOUT);
                ByteArrayOutputStream received = new ByteArrayOutputStream();
                InputStream in = socket.getInputStream();
                int value;
                while ((value = in.read()) >= 0) {
                    received.write(value);
                }
                assertEquals("bye", received.toString("US-ASCII"));
                assertEquals(-1, in.read());
                // The close_notify of the peer has been answered: writing is over as well.
                try {
                    socket.getOutputStream().write(1);
                    fail("the connection is shut down");
                } catch (IOException e) {
                    // expected
                }
            }
            serverThread.join(TIMEOUT);
            assertNull(failure.get());
        }
    }

    @Test(timeout = 60_000)
    public void closedSocketRejectsIo() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
            SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                .createSocket("localhost", server.port());
            socket.setSoTimeout(TIMEOUT);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            assertEcho(socket, random(10, 11));
            socket.close();
            socket.close();
            assertTrue(socket.isClosed());
            try {
                out.write(1);
                fail("closed");
            } catch (IOException e) {
                // expected
            }
            try {
                in.read();
                fail("closed");
            } catch (IOException e) {
                // expected
            }
            try {
                socket.getInputStream();
                fail("closed");
            } catch (SocketException e) {
                // expected
            }
        }
    }

    /** The native handle of the socket engine's connection: 0 once it has been released. */
    private static long nativeConnection(SSLSocket socket) throws Exception {
        java.lang.reflect.Field engineField = HiTlsSocket.class.getDeclaredField("engine");
        engineField.setAccessible(true);
        Object engine = engineField.get(socket);
        java.lang.reflect.Field connField = HiTlsEngine.class.getDeclaredField("conn");
        connField.setAccessible(true);
        return connField.getLong(engine);
    }

    @Test(timeout = 60_000)
    public void shutdownOutputSendsCloseNotifyAndKeepsReceiving() throws Exception {
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket("localhost", server.port())) {
                socket.setSoTimeout(TIMEOUT);
                byte[] data = random(1000, 1);
                socket.getOutputStream().write(data);
                socket.getOutputStream().flush();
                socket.shutdownOutput(); // our close_notify, then the TCP half-close
                // The echo that the server wrote before its own close_notify must still arrive.
                byte[] received = new byte[data.length];
                new DataInputStream(socket.getInputStream()).readFully(received);
                assertArrayEquals(data, received);
                // Then the server's close_notify ends the stream.
                assertEquals(-1, socket.getInputStream().read());
                socket.close();
                // Closing the socket releases the engine's native connection.
                assertEquals(0, nativeConnection(socket));
            }
        }
    }

    @Test(timeout = 60_000)
    public void endOfStreamWithoutCloseNotify() throws Exception {
        // A transport that ends without the peer's close_notify is a plain end of stream by
        // default. The property that turns it into a truncation error is read once when
        // HiTlsSocket is loaded, so that path runs in a process of its own — see below.
        assertEquals(-1, readAfterTruncation());
    }

    @Test(timeout = 60_000)
    public void endOfStreamWithoutCloseNotifyIsAnErrorWhenThePropertyIsSet() throws Exception {
        // The property is read once when the class is loaded, so the error path needs a JVM
        // that starts with it — the way the reference implementation's tests run such a case
        // ("othervm"): a class that is already loaded cannot be made to see another setting.
        List<String> command = new ArrayList<>();
        command.add(new File(new File(System.getProperty("java.home"), "bin"), "java").getPath());
        command.add("-Dcom.sun.net.ssl.requireCloseNotify=true");
        String nativePath = System.getProperty("openhitls.native.path");
        if (nativePath != null && !nativePath.trim().isEmpty()) {
            command.add("-Dopenhitls.native.path=" + nativePath);
        }
        String root = System.getProperty("openhitls.root");
        if (root != null && !root.trim().isEmpty()) {
            command.add("-Dopenhitls.root=" + root);
        }
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(TruncationCheck.class.getName());

        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output;
        try (InputStream processOutput = process.getInputStream()) {
            ByteArrayOutputStream received = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            for (int read; (read = processOutput.read(buffer)) >= 0;) {
                received.write(buffer, 0, read);
            }
            output = received.toString();
        }
        assertTrue(output, process.waitFor() == 0);
        assertTrue(output, output.contains(TruncationCheck.TRUNCATION_REPORTED));
    }

    /**
     * Runs the truncation scenario and returns what the read after the data reports: -1 for a
     * plain end of stream, or the {@link SSLProtocolException} that the property asks for.
     */
    private static int readAfterTruncation() throws Exception {
        final byte[] data = {1, 2, 3};
        try (ServerSocket plainListener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Socket plainClient = new Socket(InetAddress.getLoopbackAddress(), plainListener.getLocalPort());
            final Socket plainServer = plainListener.accept();
            final SSLSocket server = (SSLSocket) serverContext(TestPki.server(TestPki.EC))
                    .getSocketFactory()
                    .createSocket(plainServer, "localhost", plainClient.getLocalPort(), true);
            server.setUseClientMode(false);
            try (SSLSocket client = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket(plainClient, "localhost", plainListener.getLocalPort(), true)) {
                Thread serverThread = new Thread(() -> {
                    try {
                        server.setSoTimeout(TIMEOUT);
                        server.startHandshake();
                        server.getOutputStream().write(data);
                        server.getOutputStream().flush();
                        plainServer.close(); // the end of the stream, without close_notify
                    } catch (IOException e) {
                        // the client may have given up on this connection already
                    }
                }, "abrupt-server");
                serverThread.setDaemon(true);
                serverThread.start();

                client.setSoTimeout(TIMEOUT);
                client.startHandshake();
                byte[] received = new byte[data.length];
                new DataInputStream(client.getInputStream()).readFully(received);
                assertArrayEquals(data, received);
                int read = client.getInputStream().read();
                client.close();
                serverThread.join(TIMEOUT);
                return read;
            } finally {
                plainServer.close();
            }
        }
    }

    /**
     * Runs in a process of its own, with the truncation property set: the read after the data
     * must throw the {@link SSLProtocolException} the property asks for. Prints
     * {@link #TRUNCATION_REPORTED} on success; any other outcome leaves a non-zero exit.
     */
    public static final class TruncationCheck {
        static final String TRUNCATION_REPORTED = "truncation error reported";

        public static void main(String[] args) throws Exception {
            if (java.security.Security.getProvider(HiTls4jProvider.PROVIDER_NAME) == null) {
                java.security.Security.addProvider(new HiTls4jProvider());
            }
            try {
                int read = readAfterTruncation();
                System.err.println("the end of the stream without close_notify was reported as " + read);
                System.exit(1);
            } catch (SSLProtocolException e) {
                System.out.println(TRUNCATION_REPORTED);
                System.exit(0);
            }
        }
    }

    @Test(timeout = 60_000)
    public void closingFromInsideTheTrustManagerClosesTheTransport() throws Exception {
        final AtomicReference<SSLSocket> socketRef = new AtomicReference<>();
        TrustManager closing = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                SSLSocket socket = socketRef.get();
                if (socket != null) {
                    try {
                        socket.close();
                    } catch (IOException e) {
                        // The engine refuses closeOutbound/closeInbound from within its own
                        // callback; that must not keep the transport from being closed.
                    }
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        SSLContext clientContext = TestPki.hitlsContext("TLS", null, new TrustManager[] {closing});
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
            Socket plain = new Socket(InetAddress.getLoopbackAddress(), server.port());
            SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                .createSocket(plain, "localhost", server.port(), true);
            socketRef.set(socket);
            socket.setSoTimeout(TIMEOUT);
            try {
                socket.startHandshake();
            } catch (IOException e) {
                // expected: closing the socket from within the trust manager aborts the handshake
            }
            // The transport must be closed even though the engine rejected the close from within
            // its own callback; otherwise the file descriptor leaks to the garbage collector.
            assertTrue(plain.isClosed());
            socket.close();
        }
    }

    // ---- server socket configuration ---------------------------------------------------------

    @Test(timeout = 60_000)
    public void serverSocketConfigurationIsInherited() throws Exception {
        ServerSetup setup = listener -> {
            listener.setEnabledCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"});
            listener.setWantClientAuth(true);
        };
        try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), setup)) {
            SSLServerSocket listener = server.listener;
            assertFalse(listener.getUseClientMode());
            assertTrue(listener.getWantClientAuth());
            assertFalse(listener.getNeedClientAuth());
            assertTrue(listener.getEnableSessionCreation());
            assertTrue(Arrays.asList(listener.getSupportedProtocols()).contains(TLS13));
            assertTrue(Arrays.asList(listener.getSupportedCipherSuites()).contains("TLS_AES_128_GCM_SHA256"));
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory()
                    .createSocket("localhost", server.port())) {
                socket.setSoTimeout(TIMEOUT);
                assertEcho(socket, random(10, 12));
                assertEquals(TLS12, socket.getSession().getProtocol());
                assertEquals("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", socket.getSession().getCipherSuite());
                server.awaitSession();
                SSLSocket accepted = server.accepted.take();
                assertFalse(accepted.getUseClientMode());
                assertTrue(accepted.getWantClientAuth());
                assertArrayEquals(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
                    accepted.getEnabledCipherSuites());
            }
        }
    }

    @Test(timeout = 60_000)
    public void sessionIsResumedAcrossSockets() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
            try (EchoServer server = new EchoServer(serverContext(TestPki.server(TestPki.EC)), null)) {
                for (int i = 0; i < 3; i++) {
                    try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                            .createSocket("localhost", server.port())) {
                        socket.setSoTimeout(TIMEOUT);
                        socket.setEnabledProtocols(new String[] {protocol});
                        // Reading is what picks up the session ticket of TLS 1.3.
                        assertEcho(socket, random(100, 13 + i));
                        assertEquals(protocol, socket.getSession().getProtocol());
                        assertNotNull(socket.getSession().getPeerCertificates());
                    }
                    server.awaitSession();
                }
                assertEquals(protocol, 1, trust.serverChecks.get());
            }
        }
    }
}
