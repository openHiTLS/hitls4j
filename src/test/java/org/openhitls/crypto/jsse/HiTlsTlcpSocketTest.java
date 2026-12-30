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
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;

import org.junit.After;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.ExternalResource;
import org.openhitls.crypto.BaseTest;

/** TLCP through {@link SSLSocket} and {@link SSLServerSocket}. */
public class HiTlsTlcpSocketTest extends BaseTest {
    @ClassRule
    public static final ExternalResource PROVIDER = TlcpPki.providerFirst();

    private static final String[] SUPPORTED = {
        "TLS_ECC_SM4_GCM_SM3", "TLS_ECC_SM4_CBC_SM3", "TLS_ECDHE_SM4_GCM_SM3", "TLS_ECDHE_SM4_CBC_SM3"};
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
    private static final int TIMEOUT_MILLIS = 20_000;

    private final ExecutorService executor = Executors.newCachedThreadPool();

    @After
    public void shutDown() {
        executor.shutdownNow();
    }

    private static SSLContext server() {
        return TlcpPki.context("TLCP", TlcpPki.server().both());
    }

    private static SSLServerSocket listen(SSLContext context) throws IOException {
        SSLServerSocket socket = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 5, LOOPBACK);
        socket.setSoTimeout(TIMEOUT_MILLIS);
        return socket;
    }

    /** Accepts one connection, returns what the client sends until it closes, and leaves its session. */
    private Future<SSLSession> echo(SSLServerSocket listener) {
        return executor.submit(() -> {
            try (SSLSocket socket = (SSLSocket) listener.accept()) {
                socket.setSoTimeout(TIMEOUT_MILLIS);
                byte[] buffer = new byte[10_000];
                OutputStream out = socket.getOutputStream();
                for (int read; (read = socket.getInputStream().read(buffer)) >= 0;) {
                    out.write(buffer, 0, read);
                }
                return socket.getSession();
            }
        });
    }

    private static SSLSocket connect(SSLContext context, ServerSocket listener) throws IOException {
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(LOOPBACK, listener.getLocalPort());
        socket.setSoTimeout(TIMEOUT_MILLIS);
        return socket;
    }

    private static void assertEcho(Socket socket, int length) throws Exception {
        byte[] data = new byte[length];
        new Random(length).nextBytes(data);
        // The echo comes back while the data is still being written.
        CompletableFuture<Void> writer = CompletableFuture.runAsync(() -> {
            try {
                socket.getOutputStream().write(data);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        });
        byte[] received = new byte[length];
        new DataInputStream(socket.getInputStream()).readFully(received);
        writer.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        assertArrayEquals(data, received);
    }

    private static <T> T get(Future<T> future) throws Exception {
        try {
            return future.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        } catch (ExecutionException e) {
            throw (Exception) e.getCause();
        }
    }

    @Test
    public void settings() throws Exception {
        SSLContext context = server();
        assertArrayEquals(SUPPORTED, context.getSocketFactory().getSupportedCipherSuites());
        assertArrayEquals(SUPPORTED, context.getServerSocketFactory().getSupportedCipherSuites());
        assertEquals(2, context.getSocketFactory().getDefaultCipherSuites().length);
        assertEquals(2, context.getServerSocketFactory().getDefaultCipherSuites().length);
        try (SSLServerSocket listener = listen(context);
                SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            String[] protocols = {"TLCPv1.1"};
            assertArrayEquals(protocols, listener.getSupportedProtocols());
            assertArrayEquals(protocols, listener.getEnabledProtocols());
            assertArrayEquals(SUPPORTED, listener.getSupportedCipherSuites());
            assertArrayEquals(protocols, socket.getSupportedProtocols());
            assertArrayEquals(protocols, socket.getEnabledProtocols());
            assertArrayEquals(SUPPORTED, socket.getSupportedCipherSuites());
            assertThrows(IllegalArgumentException.class, () -> listener.setEnabledProtocols(new String[] {"TLSv1.2"}));
            assertThrows(IllegalArgumentException.class,
                () -> listener.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"}));
        }
    }

    @Test
    public void everySuiteWithClientAuthentication() throws Exception {
        SSLContext client = TlcpPki.context("TLCP", TlcpPki.client().both());
        for (String suite : SUPPORTED) {
            try (SSLServerSocket listener = listen(server())) {
                listener.setEnabledCipherSuites(SUPPORTED);
                listener.setNeedClientAuth(true);
                Future<SSLSession> accepted = echo(listener);
                try (SSLSocket socket = connect(client, listener)) {
                    socket.setEnabledCipherSuites(new String[] {suite});
                    CompletableFuture<String> completed = new CompletableFuture<>();
                    socket.addHandshakeCompletedListener(event -> completed.complete(event.getCipherSuite()));
                    assertEcho(socket, 1);
                    assertEcho(socket, 300_000);
                    assertEquals(suite, completed.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS));
                    assertEquals("TLCPv1.1", socket.getSession().getProtocol());
                    assertArrayEquals(TlcpPki.server().certificates(), socket.getSession().getPeerCertificates());
                    assertTrue(socket.toString(), socket.toString().contains("TLCPv1.1"));
                }
                SSLSession session = get(accepted);
                assertEquals(suite, session.getCipherSuite());
                assertArrayEquals(suite.contains("ECDHE") ? TlcpPki.client().certificates()
                    : TlcpPki.client().signing.chain, session.getPeerCertificates());
            }
        }
    }

    @Test
    public void resumption() throws Exception {
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TlcpPki.trustRoot());
        SSLContext client = TestPki.hitlsContext("TLCP", null, trust.asArray());
        try (SSLServerSocket listener = listen(server())) {
            byte[] id = null;
            for (int i = 0; i < 3; i++) {
                Future<SSLSession> accepted = echo(listener);
                try (SSLSocket socket = connect(client, listener)) {
                    assertEcho(socket, 100);
                    if (i > 0) {
                        assertArrayEquals(id, socket.getSession().getId());
                    }
                    id = socket.getSession().getId();
                    assertArrayEquals(TlcpPki.server().certificates(), socket.getSession().getPeerCertificates());
                }
                SSLSession session = get(accepted);
                assertArrayEquals(id, session.getId());
                assertThrows(SSLPeerUnverifiedException.class, session::getPeerCertificates);
            }
            assertEquals("signing and encryption certificate, once each", 2, trust.serverChecks.get());
        }
    }

    @Test
    public void endpointIdentificationAndServerName() throws Exception {
        for (TrustManager[] trust : new TrustManager[][] {
                TlcpPki.trustRoot(), TestPki.plainTrustManagers(TlcpPki.trustRoot())}) {
            SSLContext client = TestPki.hitlsContext("TLCP", null, trust);
            for (String host : new String[] {"localhost", "wrong.example"}) {
                try (SSLServerSocket listener = listen(server())) {
                    TestPki.RecordingSniMatcher matcher = new TestPki.RecordingSniMatcher();
                    SSLParameters parameters = listener.getSSLParameters();
                    parameters.setSNIMatchers(Collections.<SNIMatcher>singletonList(matcher));
                    listener.setSSLParameters(parameters);
                    Future<SSLSession> accepted = echo(listener);
                    try (Socket transport = new Socket(LOOPBACK, listener.getLocalPort());
                            SSLSocket socket = (SSLSocket) client.getSocketFactory().createSocket(transport, host,
                                listener.getLocalPort(), true)) {
                        parameters = socket.getSSLParameters();
                        parameters.setEndpointIdentificationAlgorithm("HTTPS");
                        parameters.setServerNames(Collections.singletonList(new SNIHostName(host)));
                        socket.setSSLParameters(parameters);
                        if ("localhost".equals(host)) {
                            assertEcho(socket, 100);
                        } else {
                            assertThrows(SSLException.class, socket::startHandshake);
                        }
                    }
                    if ("localhost".equals(host)) {
                        get(accepted);
                    } else {
                        assertThrows(SSLException.class, (() -> get(accepted)));
                    }
                    assertEquals(host, matcher.seen);
                }
            }
        }
    }

    /**
     * A transport that outlives the TLCP connection: the socket may not read past the last record of
     * the connection, so it has to find the records by their headers.
     */
    @Test
    public void transportIsReusedAfterClose() throws Exception {
        byte[] plain = "plain text after TLCP".getBytes(StandardCharsets.US_ASCII);
        try (ServerSocket listener = new ServerSocket(0, 5, LOOPBACK)) {
            Callable<byte[]> serverSide = () -> {
                try (Socket transport = listener.accept()) {
                    transport.setSoTimeout(TIMEOUT_MILLIS);
                    SSLSocket socket = (SSLSocket) server().getSocketFactory().createSocket(transport, null,
                        transport.getPort(), false);
                    socket.setUseClientMode(false);
                    byte[] data = new byte[1000];
                    new DataInputStream(socket.getInputStream()).readFully(data);
                    socket.getOutputStream().write(data);
                    assertEquals(-1, socket.getInputStream().read());
                    socket.close();
                    assertFalse(transport.isClosed());
                    byte[] rest = new byte[plain.length];
                    new DataInputStream(transport.getInputStream()).readFully(rest);
                    return rest;
                }
            };
            Future<byte[]> received = executor.submit(serverSide);
            try (Socket transport = new Socket(LOOPBACK, listener.getLocalPort())) {
                transport.setSoTimeout(TIMEOUT_MILLIS);
                SSLSocket socket = (SSLSocket) TlcpPki.context("TLCP").getSocketFactory().createSocket(transport,
                    "localhost", listener.getLocalPort(), false);
                assertEcho(socket, 1000);
                socket.close();
                assertFalse(transport.isClosed());
                transport.getOutputStream().write(plain);
                assertArrayEquals(plain, get(received));
            }
        }
    }

    /** A TLS client on a TLCP port gets an alert, not just a closed connection. */
    @Test
    public void tlsClientIsTurnedDown() throws Exception {
        SSLContext tls = TestPki.hitlsContext("TLS", null, TestPki.trustRoot());
        try (SSLServerSocket listener = listen(server())) {
            Future<SSLSession> accepted = echo(listener);
            try (SSLSocket socket = connect(tls, listener)) {
                SSLException failure = assertThrows(SSLException.class, socket::startHandshake);
                assertTrue(failure.getMessage(), failure.getMessage().contains("protocol_version"));
            }
            assertThrows(SSLException.class, () -> get(accepted));
        }
    }
}
