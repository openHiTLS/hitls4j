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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;
import static org.junit.Assume.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Security;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import javax.crypto.KeyAgreement;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

/** openHiTLS on one side, the JDK's own JSSE provider on the other. */
public class HiTlsInteropTest extends BaseTest {
    private static final String JDK = "SunJSSE";
    private static final String HITLS = HiTls4jProvider.PROVIDER_NAME;
    private static final String TLS13 = "TLSv1.3";
    private static final String TLS12 = "TLSv1.2";
    private static final String DTLS12 = "DTLSv1.2";

    private static void assumeJdkProvider(String protocol) {
        assumeNotNull(Security.getProvider(JDK));
        try {
            SSLContext context = SSLContext.getInstance(protocol.startsWith("DTLS") ? "DTLS" : "TLS", JDK);
            context.init(null, null, null);
            assumeTrue(Arrays.asList(context.getSupportedSSLParameters().getProtocols()).contains(protocol));
        } catch (Exception e) {
            assumeTrue(protocol + " is not available from " + JDK + ": " + e, false);
        }
    }

    private static SSLContext context(String provider, boolean dtls, TrustManager[] trustManagers,
            TestPki.Identity... identities) {
        KeyManager[] keyManagers = identities.length == 0 ? null : TestPki.keyManagers(identities);
        return TestPki.context(dtls ? "DTLS" : "TLS", provider, keyManagers, trustManagers);
    }

    private static SSLContext context(String provider, TestPki.Identity... identities) {
        return context(provider, false, TestPki.trustRoot(), identities);
    }

    private static byte[] random(int length, long seed) {
        byte[] data = new byte[length];
        new Random(seed).nextBytes(data);
        return data;
    }

    private static void assertRoundTrip(EnginePair pair, int length) throws SSLException {
        byte[] data = random(length, length);
        assertArrayEquals("client to server, " + length + " bytes", data, pair.transfer(pair.client, data));
        assertArrayEquals("server to client, " + length + " bytes", data, pair.transfer(pair.server, data));
    }

    private static void setAlpn(SSLEngine engine, String... protocols) {
        SSLParameters parameters = engine.getSSLParameters();
        PlatformApi.setApplicationProtocols(parameters, protocols);
        engine.setSSLParameters(parameters);
    }

    private static String applicationProtocol(SSLEngine engine) throws Exception {
        Method method;
        try {
            method = SSLEngine.class.getMethod("getApplicationProtocol");
        } catch (NoSuchMethodException e) {
            assumeTrue("ALPN API is not available on this JDK", false);
            return null;
        }
        return (String) method.invoke(engine);
    }

    /** The two ways of pairing the providers: {client, server}. */
    private static final String[][] DIRECTIONS = {{HITLS, JDK}, {JDK, HITLS}};

    /**
     * Whether the SunJSSE server can resume a session of an openHiTLS client.
     *
     * <p>In TLS 1.3 the client sends key shares for X25519MLKEM768 and x25519. SunJSSE has x25519
     * since Java 11; before that it has neither group and asks for a second ClientHello, and it
     * does not resume a session after such a HelloRetryRequest.</p>
     */
    private static boolean jdkServerResumes(String protocol, String[] direction) {
        if (!protocol.equals(TLS13) || !direction[0].equals(HITLS) || !direction[1].equals(JDK)) {
            return true;
        }
        try {
            KeyAgreement.getInstance("X25519", "SunEC");
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    // ---- TLS engines -------------------------------------------------------------------------

    @Test
    public void tlsHandshakeAndData() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                for (String keyAlgorithm : new String[] {TestPki.EC, TestPki.RSA}) {
                    String label = protocol + " " + direction[0] + " -> " + direction[1] + " " + keyAlgorithm;
                    TestPki.Identity identity = TestPki.server(keyAlgorithm);
                    EnginePair pair = EnginePair.tls(context(direction[0]), context(direction[1], identity));
                    pair.client.setEnabledProtocols(new String[] {protocol});
                    try {
                        pair.handshake();
                        assertEquals(label, protocol, pair.client.getSession().getProtocol());
                        assertEquals(label, protocol, pair.server.getSession().getProtocol());
                        assertEquals(label, pair.client.getSession().getCipherSuite(),
                            pair.server.getSession().getCipherSuite());
                        assertArrayEquals(label, identity.chain, pair.client.getSession().getPeerCertificates());
                        for (int length : new int[] {1, 1000, 16384, 100_000}) {
                            assertRoundTrip(pair, length);
                        }
                        pair.close(pair.client);
                        assertTrue(label, pair.server.isInboundDone() && pair.server.isOutboundDone());
                        assertTrue(label, pair.client.isInboundDone() && pair.client.isOutboundDone());
                    } catch (Exception | AssertionError e) {
                        throw new AssertionError(label + ": " + e, e);
                    }
                }
            }
        }
    }

    @Test
    public void tlsCloseStartedByServer() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                EnginePair pair = EnginePair.tls(context(direction[0]),
                    context(direction[1], TestPki.server(TestPki.EC)));
                pair.client.setEnabledProtocols(new String[] {protocol});
                pair.handshake();
                assertRoundTrip(pair, 100);
                pair.close(pair.server);
                assertTrue(pair.client.isInboundDone() && pair.client.isOutboundDone());
            }
        }
    }

    @Test
    public void tlsCipherSuites() throws Exception {
        assumeJdkProvider(TLS13);
        SSLContext jdkProbe = context(JDK);
        List<String> jdkSuites = Arrays.asList(jdkProbe.getDefaultSSLParameters().getCipherSuites());
        List<String> common = new ArrayList<>();
        for (String suite : context(HITLS).getSupportedSSLParameters().getCipherSuites()) {
            if (jdkSuites.contains(suite)) {
                common.add(suite);
            }
        }
        assertTrue("common suites: " + common, common.size() >= 8);
        StringBuilder failures = new StringBuilder();
        for (String suite : common) {
            for (String[] direction : DIRECTIONS) {
                String label = suite + " " + direction[0] + " -> " + direction[1];
                try {
                    EnginePair pair = EnginePair.tls(context(direction[0]),
                        context(direction[1], TestPki.server(TestPki.EC), TestPki.server(TestPki.RSA)));
                    String protocol = suite.contains("_WITH_") ? TLS12 : TLS13;
                    pair.client.setEnabledProtocols(new String[] {protocol});
                    pair.server.setEnabledProtocols(new String[] {protocol});
                    pair.client.setEnabledCipherSuites(new String[] {suite});
                    pair.server.setEnabledCipherSuites(new String[] {suite});
                    pair.handshake();
                    assertEquals(suite, pair.client.getSession().getCipherSuite());
                    assertEquals(suite, pair.server.getSession().getCipherSuite());
                    for (int length : new int[] {1, 16, 17, 16384, 16385, 50_000}) {
                        assertRoundTrip(pair, length);
                    }
                    pair.close(pair.client);
                } catch (Exception | AssertionError e) {
                    failures.append('\n').append(label).append(": ").append(e);
                }
            }
        }
        assertEquals("", failures.toString());
    }

    @Test
    public void tlsClientAuthentication() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                for (String keyAlgorithm : new String[] {TestPki.EC, TestPki.RSA}) {
                    String label = protocol + " " + direction[0] + " -> " + direction[1] + " " + keyAlgorithm;
                    TestPki.Identity clientIdentity = TestPki.client(keyAlgorithm);
                    EnginePair pair = EnginePair.tls(context(direction[0], clientIdentity),
                        context(direction[1], TestPki.server(TestPki.EC)));
                    pair.client.setEnabledProtocols(new String[] {protocol});
                    pair.server.setNeedClientAuth(true);
                    try {
                        pair.handshake();
                        assertArrayEquals(label, clientIdentity.chain,
                            pair.server.getSession().getPeerCertificates());
                        assertArrayEquals(label, clientIdentity.chain,
                            pair.client.getSession().getLocalCertificates());
                        assertRoundTrip(pair, 1000);
                    } catch (Exception | AssertionError e) {
                        throw new AssertionError(label + ": " + e, e);
                    }
                }
            }
        }
    }

    @Test
    public void tls13ClientAuthenticationUsesCertificateSignatures() throws Exception {
        assumeJdkProvider(TLS13);
        TestPki.Identity rsa = TestPki.client(TestPki.RSA);
        for (String algorithm : new String[] {"PKIX", "NewSunX509"}) {
            SSLContext client = TestPki.hitlsContext("TLS", TestPki.keyManagers(algorithm, rsa), TestPki.trustRoot());
            EnginePair pair = EnginePair.tls(client, context(JDK, TestPki.server(TestPki.RSA)));
            pair.client.setEnabledProtocols(new String[] {TLS13});
            pair.server.setNeedClientAuth(true);
            pair.handshake();
            assertArrayEquals(algorithm, rsa.chain, pair.server.getSession().getPeerCertificates());
            ExtendedSSLSession session = (ExtendedSSLSession) pair.client.getSession();
            assertTrue(algorithm, Arrays.asList(session.getPeerSupportedSignatureAlgorithms())
                .contains(rsa.leaf().getSigAlgName()));
            pair.close(pair.client);
        }
    }

    @Test
    public void tlsClientAuthenticationMissing() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                EnginePair pair = EnginePair.tls(context(direction[0]),
                    context(direction[1], TestPki.server(TestPki.EC)));
                pair.client.setEnabledProtocols(new String[] {protocol});
                pair.server.setNeedClientAuth(true);
                pair.handshakeExpectingFailure();
                pair.deliverAlert(pair.server);
            }
        }
    }

    @Test
    public void tlsUntrustedPeer() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                String label = protocol + " " + direction[0] + " -> " + direction[1];
                SSLContext clientContext = context(direction[0], false,
                    TestPki.trustManagers(TestPki.otherRoot().certificate));
                EnginePair pair = EnginePair.tls(clientContext, context(direction[1], TestPki.server(TestPki.EC)));
                pair.client.setEnabledProtocols(new String[] {protocol});
                SSLException failure = pair.handshakeExpectingFailure();
                boolean certificateProblem = false;
                for (Throwable t = failure; t != null; t = t.getCause()) {
                    certificateProblem |= t instanceof CertificateException;
                }
                assertTrue(label + ": " + failure, certificateProblem);
                // The reason the server reports depends on the pairing: an openHiTLS client sends this alert
                // before it has switched to its TLS 1.3 handshake write key, which the JDK reads as a damaged
                // record instead of as the alert.
                assertNotNull(label, pair.deliverAlert(pair.client));
            }
        }
    }

    @Test
    public void tlsApplicationProtocol() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                String label = protocol + " " + direction[0] + " -> " + direction[1];
                EnginePair pair = EnginePair.tls(context(direction[0]),
                    context(direction[1], TestPki.server(TestPki.EC)));
                pair.client.setEnabledProtocols(new String[] {protocol});
                setAlpn(pair.client, "spdy/3", "h2", "http/1.1");
                setAlpn(pair.server, "h2", "http/1.1");
                pair.handshake();
                assertEquals(label, "h2", applicationProtocol(pair.client));
                assertEquals(label, "h2", applicationProtocol(pair.server));
                assertRoundTrip(pair, 10);

                EnginePair none = EnginePair.tls(context(direction[0]),
                    context(direction[1], TestPki.server(TestPki.EC)));
                none.client.setEnabledProtocols(new String[] {protocol});
                setAlpn(none.client, "h2");
                none.handshake();
                assertEquals(label, "", applicationProtocol(none.client));
                assertEquals(label, "", applicationProtocol(none.server));
            }
        }
    }

    @Test
    public void tlsServerNameIndication() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                String label = protocol + " " + direction[0] + " -> " + direction[1];
                EnginePair pair = new EnginePair(
                    context(direction[0]).createSSLEngine("www.test.hitls4j.example", 443),
                    context(direction[1], TestPki.server(TestPki.EC)).createSSLEngine(), false);
                pair.client.setEnabledProtocols(new String[] {protocol});
                SSLParameters parameters = pair.client.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                pair.client.setSSLParameters(parameters);
                pair.handshake();
                ExtendedSSLSession serverSession = (ExtendedSSLSession) pair.server.getSession();
                assertEquals(label, 1, serverSession.getRequestedServerNames().size());
                assertEquals(label, new SNIHostName("www.test.hitls4j.example"),
                    serverSession.getRequestedServerNames().get(0));
            }
        }
    }

    @Test
    public void tlsSessionResumption() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                String label = protocol + " " + direction[0] + " -> " + direction[1];
                TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
                SSLContext clientContext = context(direction[0], false, trust.asArray());
                SSLContext serverContext = context(direction[1], TestPki.server(TestPki.EC));

                EnginePair first = EnginePair.tls(clientContext, serverContext);
                first.client.setEnabledProtocols(new String[] {protocol});
                first.handshake();
                assertRoundTrip(first, 100);
                assertEquals(label, 1, trust.serverChecks.get());
                long fullHandshakeBytes = first.toClient.bytes;
                first.close(first.client);

                EnginePair second = EnginePair.tls(clientContext, serverContext);
                second.client.setEnabledProtocols(new String[] {protocol});
                second.handshake();
                if (jdkServerResumes(protocol, direction)) {
                    assertEquals(label + ": the trust manager is not asked again", 1, trust.serverChecks.get());
                    assertTrue(label + ": resumed " + second.toClient.bytes + " vs full " + fullHandshakeBytes,
                        second.toClient.bytes < fullHandshakeBytes);
                } else {
                    assertEquals(label + ": full handshake", 2, trust.serverChecks.get());
                }
                SSLSession resumed = second.client.getSession();
                assertEquals(label, protocol, resumed.getProtocol());
                assertArrayEquals(label, TestPki.server(TestPki.EC).chain, resumed.getPeerCertificates());
                assertRoundTrip(second, 100);
                second.close(second.client);
            }
        }
    }

    @Test
    public void tlsSessionResumptionWithServerName() throws Exception {
        String name = "www.test.hitls4j.example";
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                for (boolean withMatcher : new boolean[] {true, false}) {
                    String label = protocol + " " + direction[0] + " -> " + direction[1]
                        + (withMatcher ? ", server with matcher" : ", server without matcher");
                    // SunJSSE acknowledges a server name only if it has matchers. Without the
                    // acknowledgement the stack of a client limited to TLS 1.2 keeps no name with the
                    // session and cannot resume under it; the name still has to be sent.
                    boolean resumable = jdkServerResumes(protocol, direction)
                        && (withMatcher || protocol.equals(TLS13) || direction[0].equals(JDK));
                    TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
                    SSLContext clientContext = context(direction[0], false, trust.asArray());
                    SSLContext serverContext = context(direction[1], TestPki.server(TestPki.EC));
                    for (int connection = 0; connection < 3; connection++) {
                        String step = label + ", connection " + connection;
                        EnginePair pair = new EnginePair(clientContext.createSSLEngine(name, 443),
                            serverContext.createSSLEngine(), false);
                        pair.client.setEnabledProtocols(new String[] {protocol});
                        TestPki.RecordingSniMatcher matcher = new TestPki.RecordingSniMatcher();
                        if (withMatcher) {
                            SSLParameters serverParameters = pair.server.getSSLParameters();
                            serverParameters.setSNIMatchers(Collections.<SNIMatcher>singletonList(matcher));
                            pair.server.setSSLParameters(serverParameters);
                        }
                        pair.handshake();
                        assertEquals(step, resumable ? 1 : connection + 1, trust.serverChecks.get());
                        if (withMatcher) {
                            assertEquals(step, name, matcher.seen);
                        } else {
                            ExtendedSSLSession serverSession = (ExtendedSSLSession) pair.server.getSession();
                            assertEquals(step, Collections.<SNIServerName>singletonList(new SNIHostName(name)),
                                serverSession.getRequestedServerNames());
                        }
                        assertRoundTrip(pair, 100);
                        pair.close(pair.client);
                    }
                }
            }
        }
    }

    // ---- DTLS engines ------------------------------------------------------------------------

    @Test
    public void dtls12HandshakeAndData() throws Exception {
        assumeJdkProvider(DTLS12);
        for (String[] direction : DIRECTIONS) {
            for (String keyAlgorithm : new String[] {TestPki.EC, TestPki.RSA}) {
                String label = direction[0] + " -> " + direction[1] + " " + keyAlgorithm;
                TestPki.Identity identity = TestPki.server(keyAlgorithm);
                EnginePair pair = EnginePair.dtls(context(direction[0], true, TestPki.trustRoot()),
                    context(direction[1], true, TestPki.trustRoot(), identity));
                pair.client.setEnabledProtocols(new String[] {DTLS12});
                try {
                    pair.handshake();
                    assertEquals(label, DTLS12, pair.client.getSession().getProtocol());
                    assertEquals(label, DTLS12, pair.server.getSession().getProtocol());
                    assertEquals(label, pair.client.getSession().getCipherSuite(),
                        pair.server.getSession().getCipherSuite());
                    assertArrayEquals(label, identity.chain, pair.client.getSession().getPeerCertificates());
                    for (int length : new int[] {1, 1000, 5000}) {
                        assertRoundTrip(pair, length);
                    }
                } catch (Exception | AssertionError e) {
                    throw new AssertionError(label + ": " + e, e);
                }
            }
        }
    }

    @Test
    public void dtls12ClientAuthentication() throws Exception {
        assumeJdkProvider(DTLS12);
        for (String[] direction : DIRECTIONS) {
            String label = direction[0] + " -> " + direction[1];
            TestPki.Identity clientIdentity = TestPki.client(TestPki.EC);
            EnginePair pair = EnginePair.dtls(context(direction[0], true, TestPki.trustRoot(), clientIdentity),
                context(direction[1], true, TestPki.trustRoot(), TestPki.server(TestPki.RSA)));
            pair.client.setEnabledProtocols(new String[] {DTLS12});
            pair.server.setNeedClientAuth(true);
            try {
                pair.handshake();
                assertArrayEquals(label, clientIdentity.chain, pair.server.getSession().getPeerCertificates());
                assertRoundTrip(pair, 2000);
            } catch (Exception | AssertionError e) {
                throw new AssertionError(label + ": " + e, e);
            }
        }
    }

    // ---- sockets -----------------------------------------------------------------------------

    @Test(timeout = 120_000)
    public void socketsAgainstJdkProvider() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            assumeJdkProvider(protocol);
            for (String[] direction : DIRECTIONS) {
                String label = protocol + " " + direction[0] + " -> " + direction[1];
                TestPki.Identity clientIdentity = TestPki.client(TestPki.EC);
                try (HiTlsSocketTest.EchoServer server = new HiTlsSocketTest.EchoServer(
                        context(direction[1], TestPki.server(TestPki.RSA)),
                        listener -> listener.setWantClientAuth(true))) {
                    for (int i = 0; i < 2; i++) {
                        try (SSLSocket socket = (SSLSocket) context(direction[0], clientIdentity)
                                .getSocketFactory().createSocket("localhost", server.port())) {
                            socket.setSoTimeout(20_000);
                            socket.setEnabledProtocols(new String[] {protocol});
                            SSLParameters parameters = socket.getSSLParameters();
                            parameters.setEndpointIdentificationAlgorithm("HTTPS");
                            socket.setSSLParameters(parameters);
                            socket.startHandshake();
                            assertEquals(label, protocol, socket.getSession().getProtocol());
                            HiTlsSocketTest.assertEcho(socket, random(1, 1));
                            HiTlsSocketTest.assertEcho(socket, random(200_000, 2));
                            SSLSession serverSession = server.awaitSession();
                            assertEquals(label, protocol, serverSession.getProtocol());
                            assertArrayEquals(label, clientIdentity.chain, serverSession.getPeerCertificates());
                        }
                    }
                    assertTrue(label + ": " + server.failures, server.failures.isEmpty());
                }
            }
        }
    }

    // ---- HTTPS with the JDK's HTTP server and client -----------------------------------------

    private static com.sun.net.httpserver.HttpsServer startHttpsServer(SSLContext context) throws Exception {
        com.sun.net.httpserver.HttpsServer server = com.sun.net.httpserver.HttpsServer
            .create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new com.sun.net.httpserver.HttpsConfigurator(context));
        server.createContext("/echo", exchange -> {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            try (InputStream in = exchange.getRequestBody()) {
                int read;
                while ((read = in.read(buffer)) >= 0) {
                    body.write(buffer, 0, read);
                }
            }
            byte[] response = body.toByteArray();
            exchange.sendResponseHeaders(200, response.length == 0 ? -1 : response.length);
            if (response.length > 0) {
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(response);
                }
            }
            exchange.close();
        });
        server.start();
        return server;
    }

    private static byte[] post(SSLContext clientContext, int port, byte[] body) throws Exception {
        HttpsURLConnection connection =
            (HttpsURLConnection) new URL("https://localhost:" + port + "/echo").openConnection();
        connection.setSSLSocketFactory(clientContext.getSocketFactory());
        connection.setConnectTimeout(20_000);
        connection.setReadTimeout(20_000);
        connection.setDoOutput(true);
        connection.setRequestMethod("POST");
        connection.setFixedLengthStreamingMode(body.length);
        try (OutputStream out = connection.getOutputStream()) {
            out.write(body);
        }
        assertEquals(200, connection.getResponseCode());
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        try (InputStream in = connection.getInputStream()) {
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                response.write(buffer, 0, read);
            }
        }
        return response.toByteArray();
    }

    @Test(timeout = 120_000)
    public void httpsServerAndClientOfTheJdk() throws Exception {
        // The HTTP server drives an SSLEngine, HttpsURLConnection an SSLSocket.
        String[][] combinations = {{HITLS, HITLS}, {HITLS, JDK}, {JDK, HITLS}};
        for (String[] combination : combinations) {
            if (JDK.equals(combination[0]) || JDK.equals(combination[1])) {
                assumeJdkProvider(TLS13);
            }
            String label = "client " + combination[0] + ", server " + combination[1];
            com.sun.net.httpserver.HttpsServer server =
                startHttpsServer(context(combination[1], TestPki.server(TestPki.EC)));
            try {
                SSLContext clientContext = context(combination[0]);
                int port = server.getAddress().getPort();
                byte[] small = "hello https".getBytes(StandardCharsets.UTF_8);
                assertArrayEquals(label, small, post(clientContext, port, small));
                byte[] large = random(500_000, 21);
                assertArrayEquals(label, large, post(clientContext, port, large));
            } catch (Exception | AssertionError e) {
                throw new AssertionError(label + ": " + e, e);
            } finally {
                server.stop(0);
            }
        }
    }
}
