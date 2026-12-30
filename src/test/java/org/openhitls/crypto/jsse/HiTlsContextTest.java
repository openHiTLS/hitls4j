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

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.AlgorithmParameters;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.core.TlsNative;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

/** The {@code SSLContext} services of the provider and what hangs off a context. */
public class HiTlsContextTest extends BaseTest {
    private static final String HITLS = HiTls4jProvider.PROVIDER_NAME;
    private static final String[] TLS_PROTOCOLS = {"TLSv1.3", "TLSv1.2"};
    private static final String[] DTLS_PROTOCOLS = {"DTLSv1.3", "DTLSv1.2"};

    @Rule
    public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    private static SSLContext serverContext() {
        return TestPki.hitlsContext("TLS", TestPki.keyManagers(TestPki.server(TestPki.EC)), TestPki.trustRoot());
    }

    private static SSLContext clientContext() {
        return TestPki.hitlsContext("TLS", null, TestPki.trustRoot());
    }

    private static EnginePair pair(SSLContext clientContext, SSLContext serverContext, int port) {
        return new EnginePair(clientContext.createSSLEngine("localhost", port), serverContext.createSSLEngine(),
            false);
    }

    private static EnginePair pair(SSLContext client, SSLContext server, int port, String protocol) {
        EnginePair pair = new EnginePair(client.createSSLEngine("localhost", port),
            server.createSSLEngine("localhost", 50000 + port), protocol.startsWith("DTLS"));
        pair.client.setEnabledProtocols(new String[] {protocol});
        pair.server.setEnabledProtocols(new String[] {protocol});
        return pair;
    }

    private static List<String> ids(SSLSessionContext context) {
        List<String> ids = new ArrayList<>();
        for (Enumeration<byte[]> e = context.getIds(); e.hasMoreElements();) {
            ids.add(Arrays.toString(e.nextElement()));
        }
        return ids;
    }

    private static boolean hasCause(Throwable error, Class<? extends Throwable> type) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (type.isInstance(t)) {
                return true;
            }
        }
        return false;
    }

    // ---- services ----------------------------------------------------------------------------

    @Test
    public void contextServicesAreRegistered() throws Exception {
        Provider provider = Security.getProvider(HITLS);
        for (String protocol : new String[] {"TLS", "TLSv1.2", "TLSv1.3", "DTLS", "DTLSv1.2", "DTLSv1.3",
            "Default"}) {
            assertNotNull(protocol, provider.getService("SSLContext", protocol));
            SSLContext context = SSLContext.getInstance(protocol, HITLS);
            assertSame(protocol, provider, context.getProvider());
            assertEquals(protocol, context.getProtocol());
        }
        for (String protocol : new String[] {"SSLv3", "TLSv1", "TLSv1.1", "DTLSv1.0"}) {
            try {
                SSLContext.getInstance(protocol, HITLS);
                fail(protocol);
            } catch (NoSuchAlgorithmException e) {
                // expected
            }
        }
    }

    @Test
    public void protocolsOfEachContext() throws Exception {
        Object[][] expectations = {
            {"TLS", TLS_PROTOCOLS, TLS_PROTOCOLS},
            {"TLSv1.3", TLS_PROTOCOLS, TLS_PROTOCOLS},
            {"TLSv1.2", new String[] {"TLSv1.2"}, TLS_PROTOCOLS},
            {"Default", TLS_PROTOCOLS, TLS_PROTOCOLS},
            {"DTLS", DTLS_PROTOCOLS, DTLS_PROTOCOLS},
            {"DTLSv1.3", DTLS_PROTOCOLS, DTLS_PROTOCOLS},
            {"DTLSv1.2", new String[] {"DTLSv1.2"}, DTLS_PROTOCOLS},
        };
        for (Object[] expectation : expectations) {
            String name = (String) expectation[0];
            String[] enabled = (String[]) expectation[1];
            String[] supported = (String[]) expectation[2];
            SSLContext context = SSLContext.getInstance(name, HITLS);
            if (!"Default".equals(name)) {
                context.init(null, TestPki.trustRoot(), null);
            }
            assertArrayEquals(name, enabled, context.getDefaultSSLParameters().getProtocols());
            assertArrayEquals(name, supported, context.getSupportedSSLParameters().getProtocols());
            SSLEngine engine = context.createSSLEngine();
            assertArrayEquals(name, enabled, engine.getEnabledProtocols());
            assertArrayEquals(name, supported, engine.getSupportedProtocols());
            // Everything that is supported can be switched on.
            engine.setEnabledProtocols(supported);
            assertArrayEquals(name, supported, engine.getEnabledProtocols());
        }
    }

    @Test
    public void uninitializedContextCannotBeUsed() throws Exception {
        final SSLContext context = SSLContext.getInstance("TLS", HITLS);
        Runnable[] uses = {
            context::createSSLEngine,
            () -> context.createSSLEngine("localhost", 443),
            context::getSocketFactory,
            context::getServerSocketFactory,
            context::getDefaultSSLParameters,
            context::getSupportedSSLParameters,
        };
        for (int i = 0; i < uses.length; i++) {
            try {
                uses[i].run();
                fail("use " + i);
            } catch (IllegalStateException e) {
                // expected
            }
        }
        context.init(null, null, null);
        assertNotNull(context.createSSLEngine());
    }

    @Test
    public void cipherSuitesOfContextAndFactories() throws Exception {
        for (String protocol : new String[] {"TLS", "DTLS"}) {
            SSLContext context = TestPki.hitlsContext(protocol, null, TestPki.trustRoot());
            String[] defaults = context.getDefaultSSLParameters().getCipherSuites();
            String[] supported = context.getSupportedSSLParameters().getCipherSuites();
            assertTrue(protocol, defaults.length >= 3);
            assertTrue(protocol, Arrays.asList(supported).containsAll(Arrays.asList(defaults)));
            assertEquals(protocol, supported.length, new HashSet<>(Arrays.asList(supported)).size());
            for (String suite : defaults) {
                assertFalse(suite, suite.contains("_CBC_"));
            }
            for (String suite : supported) {
                assertFalse(suite, suite.startsWith("TLS_DHE_"));
                assertFalse(suite, suite.startsWith("TLS_RSA_WITH_"));
            }
            SSLEngine engine = context.createSSLEngine();
            assertArrayEquals(protocol, defaults, engine.getEnabledCipherSuites());
            assertArrayEquals(protocol, supported, engine.getSupportedCipherSuites());

            // The arrays handed out are copies.
            String first = defaults[0];
            defaults[0] = "changed";
            assertEquals(first, context.getDefaultSSLParameters().getCipherSuites()[0]);
            engine.getEnabledCipherSuites()[0] = "changed";
            assertEquals(first, engine.getEnabledCipherSuites()[0]);
        }

        SSLContext context = TestPki.hitlsContext("TLS", null, TestPki.trustRoot());
        String[] defaults = context.getDefaultSSLParameters().getCipherSuites();
        String[] supported = context.getSupportedSSLParameters().getCipherSuites();
        SSLSocketFactory socketFactory = context.getSocketFactory();
        assertArrayEquals(defaults, socketFactory.getDefaultCipherSuites());
        assertArrayEquals(supported, socketFactory.getSupportedCipherSuites());
        SSLServerSocketFactory serverSocketFactory = context.getServerSocketFactory();
        assertArrayEquals(defaults, serverSocketFactory.getDefaultCipherSuites());
        assertArrayEquals(supported, serverSocketFactory.getSupportedCipherSuites());
    }

    @Test
    public void obsoleteSuitesCannotBeOfferedOrSelected() throws Exception {
        String dhe = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256";
        String rsa = "TLS_RSA_WITH_AES_128_GCM_SHA256";
        List<String> suites = new ArrayList<>();
        if (TlsNative.cipherSuiteName(0x009e) != null) {
            suites.add(dhe);
        }
        if (TlsNative.cipherSuiteName(0x009c) != null) {
            suites.add(rsa);
        }
        suites.add("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        String[] configured = suites.toArray(new String[0]);
        for (boolean dtls : new boolean[] {false, true}) {
            String family = dtls ? "DTLS" : "TLS";
            SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.RSA)),
                TestPki.trustRoot());
            for (boolean explicit : new boolean[] {false, true}) {
                SSLContext client = TestPki.hitlsContext(family, null, TestPki.trustRoot());
                EnginePair pair = dtls ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
                pair.server.setEnabledProtocols(new String[] {family + "v1.2"});
                if (explicit) {
                    pair.client.setEnabledCipherSuites(configured);
                    assertArrayEquals(configured, pair.client.getEnabledCipherSuites());
                }
                HelloTrace trace = HelloTrace.attach(pair);
                pair.handshake();
                assertFalse(family, trace.read().clientHellos.isEmpty());
                for (HelloTrace.Hello hello : trace.clientHellos) {
                    assertTrue(hello.cipherSuites.contains(0xc02f));
                    assertFalse(hello.cipherSuites.contains(0x009e));
                    assertFalse(hello.cipherSuites.contains(0x009c));
                    for (int id : hello.cipherSuites) {
                        String suite = TlsNative.cipherSuiteName(id);
                        if (suite != null) {
                            assertFalse(suite, suite.startsWith("TLS_DHE_") || suite.startsWith("TLS_RSA_WITH_"));
                        }
                    }
                }
                assertTrue(pair.server.getSession().getCipherSuite().startsWith("TLS_ECDHE_RSA_"));
                pair.close(pair.client);
            }
            for (String obsolete : new String[] {dhe, rsa}) {
                SSLEngine engine = server.createSSLEngine();
                engine.setUseClientMode(false);
                String[] only = {obsolete};
                if (suites.contains(obsolete)) {
                    engine.setEnabledCipherSuites(only);
                    assertThrows(SSLHandshakeException.class, engine::beginHandshake);
                } else {
                    assertThrows(IllegalArgumentException.class, () -> engine.setEnabledCipherSuites(only));
                }
            }
        }
    }

    @Test
    public void cipherSuiteNamesMatchTheLibrary() {
        assertFalse(HiTlsCipherSuite.supported().isEmpty());
        for (HiTlsCipherSuite suite : HiTlsCipherSuite.supported()) {
            assertEquals(suite.name, TlsNative.cipherSuiteName(suite.id));
            assertSame(suite, HiTlsCipherSuite.forId(suite.id));
            assertSame(suite, HiTlsCipherSuite.forName(suite.name));
            assertEquals(suite.name, !suite.name.contains("_WITH_"), suite.tls13);
            assertTrue(suite.name, suite.minOverhead > 0 && suite.minOverhead <= suite.maxOverhead);
        }
        assertNull(TlsNative.cipherSuiteName(0xfffe));
        assertNull(TlsNative.cipherSuiteName(-1));
        assertNull(TlsNative.cipherSuiteName(0x10000));
        assertNull(HiTlsCipherSuite.forName("TLS_NULL_WITH_NULL_NULL"));
    }

    // ---- parameters --------------------------------------------------------------------------

    @Test
    public void engineParametersRoundTrip() throws Exception {
        SSLEngine engine = clientContext().createSSLEngine("localhost", 443);
        assertTrue(engine.getEnableSessionCreation());
        SSLParameters initial = engine.getSSLParameters();
        assertFalse(initial.getNeedClientAuth());
        assertFalse(initial.getWantClientAuth());
        assertNull(initial.getEndpointIdentificationAlgorithm());
        assertNull(initial.getAlgorithmConstraints());
        assertNull(initial.getServerNames());
        assertTrue(initial.getUseCipherSuitesOrder());
        assertEquals(0, PlatformApi.getApplicationProtocols(initial).length);

        SSLParameters parameters = engine.getSSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.2"});
        parameters.setCipherSuites(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
        parameters.setNeedClientAuth(true);
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setUseCipherSuitesOrder(false);
        List<SNIServerName> names = Collections.<SNIServerName>singletonList(new SNIHostName("a.example"));
        parameters.setServerNames(names);
        List<SNIMatcher> matchers = Collections.singletonList(SNIHostName.createSNIMatcher(".*"));
        parameters.setSNIMatchers(matchers);
        PlatformApi.setApplicationProtocols(parameters, new String[] {"h2", "http/1.1"});
        engine.setSSLParameters(parameters);

        SSLParameters read = engine.getSSLParameters();
        assertArrayEquals(new String[] {"TLSv1.2"}, read.getProtocols());
        assertArrayEquals(new String[] {"TLSv1.2"}, engine.getEnabledProtocols());
        assertArrayEquals(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, read.getCipherSuites());
        assertArrayEquals(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, engine.getEnabledCipherSuites());
        assertTrue(read.getNeedClientAuth());
        assertTrue(engine.getNeedClientAuth());
        assertFalse(read.getWantClientAuth());
        assertEquals("HTTPS", read.getEndpointIdentificationAlgorithm());
        assertFalse(read.getUseCipherSuitesOrder());
        assertEquals(names, read.getServerNames());
        assertEquals(matchers, new ArrayList<>(read.getSNIMatchers()));
        assertArrayEquals(new String[] {"h2", "http/1.1"}, PlatformApi.getApplicationProtocols(read));

        // Lists a parameter object does not carry leave the engine's settings alone.
        engine.setSSLParameters(new SSLParameters());
        read = engine.getSSLParameters();
        assertArrayEquals(new String[] {"TLSv1.2"}, read.getProtocols());
        assertArrayEquals(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, read.getCipherSuites());
        assertEquals(names, read.getServerNames());
        assertEquals(matchers, new ArrayList<>(read.getSNIMatchers()));
        assertFalse(read.getNeedClientAuth());
        assertNull(read.getEndpointIdentificationAlgorithm());
        assertEquals(0, PlatformApi.getApplicationProtocols(read).length);

        // Needing and wanting client authentication exclude each other.
        engine.setNeedClientAuth(true);
        engine.setWantClientAuth(true);
        assertFalse(engine.getNeedClientAuth());
        assertTrue(engine.getWantClientAuth());
        engine.setNeedClientAuth(true);
        assertTrue(engine.getNeedClientAuth());
        assertFalse(engine.getWantClientAuth());
        engine.setNeedClientAuth(false);
        assertFalse(engine.getNeedClientAuth());
        assertFalse(engine.getWantClientAuth());
    }

    @Test
    public void invalidParametersAreRejected() throws Exception {
        final SSLEngine engine = clientContext().createSSLEngine();
        final SSLEngine dtlsEngine = TestPki.hitlsContext("DTLS", null, TestPki.trustRoot()).createSSLEngine();
        Runnable[] attempts = {
            () -> engine.setEnabledProtocols(null),
            () -> engine.setEnabledProtocols(new String[] {"TLSv1.1"}),
            () -> engine.setEnabledProtocols(new String[] {"TLSv1.3", null}),
            () -> engine.setEnabledProtocols(new String[] {"DTLSv1.2"}),
            () -> dtlsEngine.setEnabledProtocols(new String[] {"TLSv1.3"}),
            () -> engine.setEnabledCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384", null}),
            () -> engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_CCM_8_SHA256"}),
            () -> engine.setSSLParameters(null),
            () -> engine.setSSLParameters(new SSLParameters(new String[] {"TLS_RSA_WITH_RC4_128_SHA"})),
            () -> engine.setSSLParameters(new SSLParameters(null, new String[] {"SSLv3"})),
        };
        for (int i = 0; i < attempts.length; i++) {
            try {
                attempts[i].run();
                fail("attempt " + i);
            } catch (IllegalArgumentException e) {
                // expected
            }
        }
        // A rejected call changes nothing.
        assertArrayEquals(TLS_PROTOCOLS, engine.getEnabledProtocols());
        assertArrayEquals(clientContext().getDefaultSSLParameters().getCipherSuites(),
            engine.getEnabledCipherSuites());
    }

    @Test
    public void rejectedProtocolsPreserveSuitesForHandshake() throws Exception {
        String[] suites = {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"};
        SSLParameters invalid = new SSLParameters(new String[0], new String[] {"TLSv9.9"});
        for (String family : new String[] {"TLS", "DTLS"}) {
            SSLContext client = TestPki.hitlsContext(family, null, TestPki.trustRoot());
            SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.EC)),
                TestPki.trustRoot());
            EnginePair pair = pair(client, server, 4433, family + "v1.2");
            for (SSLEngine engine : new SSLEngine[] {pair.client, pair.server}) {
                engine.setEnabledCipherSuites(suites);
                assertThrows(IllegalArgumentException.class, () -> engine.setSSLParameters(invalid));
                assertArrayEquals(family, suites, engine.getEnabledCipherSuites());
            }
            pair.handshake();
            assertEquals(family, suites[0], pair.client.getSession().getCipherSuite());
            pair.close(pair.client);
        }
    }

    @Test
    public void rejectedAlpnPreservesSocketParameters() throws Exception {
        SSLParameters invalid = new SSLParameters(null, new String[] {"TLSv1.2"});
        org.junit.Assume.assumeTrue("no ALPN API on this runtime",
            PlatformApi.getApplicationProtocols(invalid) != null);
        invalid.setNeedClientAuth(true);
        invalid.setEndpointIdentificationAlgorithm("HTTPS");
        invalid.setUseCipherSuitesOrder(false);
        PlatformApi.setApplicationProtocols(invalid, new String[] {String.join("", Collections.nCopies(256, "a"))});
        SSLContext context = clientContext();
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket();
                SSLServerSocket listener = (SSLServerSocket) context.getServerSocketFactory().createServerSocket()) {
            assertThrows(IllegalArgumentException.class, () -> socket.setSSLParameters(invalid));
            assertThrows(IllegalArgumentException.class, () -> listener.setSSLParameters(invalid));
            for (SSLParameters read : new SSLParameters[] {socket.getSSLParameters(), listener.getSSLParameters()}) {
                assertArrayEquals(TLS_PROTOCOLS, read.getProtocols());
                assertFalse(read.getNeedClientAuth());
                assertNull(read.getEndpointIdentificationAlgorithm());
                assertTrue(read.getUseCipherSuitesOrder());
            }
        }
    }

    @Test
    public void dtlsPacketSizeParameter() throws Exception {
        SSLEngine engine = TestPki.hitlsContext("DTLS", null, TestPki.trustRoot()).createSSLEngine();
        SSLParameters parameters = engine.getSSLParameters();
        org.junit.Assume.assumeTrue("no DTLS API on this runtime", PlatformApi.getMaximumPacketSize(parameters) > 0);
        assertEquals(1472, PlatformApi.getMaximumPacketSize(parameters));
        PlatformApi.setMaximumPacketSize(parameters, 600);
        engine.setSSLParameters(parameters);
        assertEquals(600, PlatformApi.getMaximumPacketSize(engine.getSSLParameters()));
        // openHiTLS does not go below its own minimum
        PlatformApi.setMaximumPacketSize(parameters, 100);
        engine.setSSLParameters(parameters);
        assertEquals(208, PlatformApi.getMaximumPacketSize(engine.getSSLParameters()));
        PlatformApi.setMaximumPacketSize(parameters, 0);
        engine.setSSLParameters(parameters);
        assertEquals(1472, PlatformApi.getMaximumPacketSize(engine.getSSLParameters()));
    }

    @Test(timeout = 60_000)
    public void serverNameOfSocketConnectedAfterParameterRoundTrip() throws Exception {
        try (HiTlsSocketTest.EchoServer server = new HiTlsSocketTest.EchoServer(serverContext(), null)) {
            try (SSLSocket socket = (SSLSocket) clientContext().getSocketFactory().createSocket()) {
                // The usual way of switching endpoint identification on, before the peer is known.
                SSLParameters parameters = socket.getSSLParameters();
                assertNull(parameters.getServerNames());
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                socket.setSSLParameters(parameters);

                InetAddress address = InetAddress.getByAddress("www.test.hitls4j.example",
                    server.listener.getInetAddress().getAddress());
                socket.connect(new InetSocketAddress(address, server.port()), 20_000);
                socket.setSoTimeout(20_000);
                socket.startHandshake();

                List<SNIServerName> expected =
                    Collections.<SNIServerName>singletonList(new SNIHostName("www.test.hitls4j.example"));
                assertEquals(expected, socket.getSSLParameters().getServerNames());
                ExtendedSSLSession serverSession = (ExtendedSSLSession) server.awaitSession();
                assertEquals(expected, serverSession.getRequestedServerNames());
                HiTlsSocketTest.assertEcho(socket, new byte[] {1, 2, 3});
            }
        }
    }

    // ---- key and trust managers --------------------------------------------------------------

    @Test
    public void managersOfOtherKindsAreIgnored() throws Exception {
        KeyManager[] foreignKeyManagers = {new KeyManager() { }};
        TrustManager[] foreignTrustManagers = {new TrustManager() { }};

        SSLContext trustless = TestPki.hitlsContext("TLS", foreignKeyManagers, foreignTrustManagers);
        SSLException failure = EnginePair.tls(trustless, serverContext()).handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));

        SSLContext keyless = TestPki.hitlsContext("TLS", foreignKeyManagers, TestPki.trustRoot());
        failure = EnginePair.tls(clientContext(), keyless).handshakeExpectingFailure();
        assertTrue(failure.toString(), failure.getMessage().contains("no certificate"));
    }

    @Test
    public void repeatedInitAffectsNewEnginesOnly() throws Exception {
        SSLContext serverContext = serverContext();
        SSLContext clientContext = clientContext();
        SSLEngine before = clientContext.createSSLEngine("localhost", 4433);
        SSLSessionContext sessionsBefore = clientContext.getClientSessionContext();

        clientContext.init(null, TestPki.trustManagers(TestPki.otherRoot().certificate), null);
        SSLEngine after = clientContext.createSSLEngine("localhost", 4433);
        assertNotSame(sessionsBefore, clientContext.getClientSessionContext());

        new EnginePair(before, serverContext.createSSLEngine(), false).handshake();
        SSLException failure =
            new EnginePair(after, serverContext.createSSLEngine(), false).handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
    }

    // ---- session contexts --------------------------------------------------------------------

    @Test
    public void sessionContextSettings() throws Exception {
        SSLContext clientContext = clientContext();
        SSLContext serverContext = serverContext();
        SSLSessionContext client = clientContext.getClientSessionContext();
        SSLSessionContext server = serverContext.getServerSessionContext();
        assertSame(client, clientContext.getClientSessionContext());
        assertSame(server, serverContext.getServerSessionContext());
        assertNotSame(clientContext.getClientSessionContext(), clientContext.getServerSessionContext());

        assertEquals(86400, client.getSessionTimeout());
        assertEquals(20480, client.getSessionCacheSize());
        assertEquals(86400, server.getSessionTimeout());
        assertEquals(20480, server.getSessionCacheSize());
        assertFalse(client.getIds().hasMoreElements());
        assertNull(client.getSession(new byte[32]));
        try {
            client.getSession(null);
            fail("null id");
        } catch (NullPointerException e) {
            // expected
        }
        try {
            client.setSessionTimeout(-1);
            fail("negative timeout");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            server.setSessionCacheSize(-1);
            fail("negative size");
        } catch (IllegalArgumentException e) {
            // expected
        }

        // Before the first connection ...
        client.setSessionTimeout(0);
        client.setSessionCacheSize(0);
        server.setSessionTimeout(3600);
        server.setSessionCacheSize(10);
        assertEquals(0, client.getSessionTimeout());
        assertEquals(0, client.getSessionCacheSize());
        TestPki.CountingTrustManager unused = new TestPki.CountingTrustManager(TestPki.trustRoot());
        assertEquals(0, unused.serverChecks.get());
        EnginePair first = pair(clientContext, serverContext, 4433);
        first.handshake();
        first.close(first.client);

        // ... and once connections exist.
        server.setSessionTimeout(0);
        server.setSessionCacheSize(0);
        client.setSessionTimeout(7200);
        client.setSessionCacheSize(3);
        assertEquals(0, server.getSessionTimeout());
        assertEquals(0, server.getSessionCacheSize());
        EnginePair second = pair(clientContext, serverContext, 4433);
        second.handshake();
        assertEquals(first.client.getSession().getCreationTime(), second.client.getSession().getCreationTime());
        assertTrue(second.toClient.bytes < first.toClient.bytes);
    }

    @Test
    public void sessionContextListsSessions() throws Exception {
        for (String protocol : TLS_PROTOCOLS) {
            SSLContext clientContext = clientContext();
            SSLContext serverContext = serverContext();
            EnginePair pair = pair(clientContext, serverContext, 4433);
            pair.client.setEnabledProtocols(new String[] {protocol});
            pair.handshake();

            SSLSession clientSession = pair.client.getSession();
            SSLSession serverSession = pair.server.getSession();
            SSLSessionContext clientSessions = clientContext.getClientSessionContext();
            SSLSessionContext serverSessions = serverContext.getServerSessionContext();
            assertSame(protocol, clientSessions, clientSession.getSessionContext());
            assertSame(protocol, serverSessions, serverSession.getSessionContext());
            assertTrue(protocol, clientSession.getId().length > 0);
            assertTrue(protocol, serverSession.getId().length > 0);
            assertSame(protocol, clientSession, clientSessions.getSession(clientSession.getId()));
            assertSame(protocol, serverSession, serverSessions.getSession(serverSession.getId()));
            assertEquals(protocol, Collections.singletonList(Arrays.toString(clientSession.getId())),
                ids(clientSessions));
            assertEquals(protocol, Collections.singletonList(Arrays.toString(serverSession.getId())),
                ids(serverSessions));
            // Nothing leaks into the other side of the same SSLContext.
            assertTrue(protocol, ids(clientContext.getServerSessionContext()).isEmpty());
            assertTrue(protocol, ids(serverContext.getClientSessionContext()).isEmpty());

            byte[] id = clientSession.getId();
            clientSession.invalidate();
            assertFalse(protocol, clientSession.isValid());
            assertNull(protocol, clientSessions.getSession(id));
            assertTrue(protocol, ids(clientSessions).isEmpty());
            // The connection itself goes on.
            assertArrayEquals(new byte[] {7}, pair.transfer(pair.client, new byte[] {7}));
        }
    }

    @Test
    public void sessionCacheSizeLimitsTheClientCache() throws Exception {
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
        SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
        SSLContext serverContext = serverContext();
        SSLSessionContext sessions = clientContext.getClientSessionContext();
        sessions.setSessionCacheSize(1);
        assertEquals(1, sessions.getSessionCacheSize());

        EnginePair first = pair(clientContext, serverContext, 1001);
        first.handshake();
        first.close(first.client);
        EnginePair second = pair(clientContext, serverContext, 1002);
        second.handshake();
        second.close(second.client);
        assertEquals(2, trust.serverChecks.get());
        assertEquals(Collections.singletonList(Arrays.toString(second.client.getSession().getId())),
            ids(sessions));

        // The session for the second peer is still there, the one for the first peer is gone.
        EnginePair resumed = pair(clientContext, serverContext, 1002);
        resumed.handshake();
        resumed.close(resumed.client);
        assertEquals(2, trust.serverChecks.get());
        EnginePair full = pair(clientContext, serverContext, 1001);
        full.handshake();
        assertEquals(3, trust.serverChecks.get());
    }

    @Test
    public void clientEvictionKeepsTheSamePeersInBothIndexes() throws Exception {
        for (String protocol : new String[] {"TLSv1.2", "TLSv1.3"}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext client = TestPki.hitlsContext("TLS", null, trust.asArray());
            SSLContext server = serverContext();
            SSLSessionContext cache = client.getClientSessionContext();
            cache.setSessionCacheSize(2);
            SSLSession[] latest = new SSLSession[4];
            for (int peer : new int[] {1, 2, 1, 3}) {
                EnginePair connection = pair(client, server, 1000 + peer);
                connection.client.setEnabledProtocols(new String[] {protocol});
                connection.handshake();
                latest[peer] = connection.client.getSession();
                connection.close(connection.client);
            }
            assertEquals(3, trust.serverChecks.get());
            assertSame(latest[1], cache.getSession(latest[1].getId()));
            assertNull(cache.getSession(latest[2].getId()));
            assertSame(latest[3], cache.getSession(latest[3].getId()));
            for (int peer : new int[] {1, 3, 2}) {
                EnginePair connection = pair(client, server, 1000 + peer);
                connection.client.setEnabledProtocols(new String[] {protocol});
                connection.handshake();
                assertEquals(peer == 2 ? 4 : 3, trust.serverChecks.get());
                connection.close(connection.client);
            }
        }
    }

    @Test
    public void overlappingResumptionKeepsTheLastCompletedConnection() throws Exception {
        for (String family : new String[] {"TLS", "DTLS"}) {
            for (boolean switchVersion : new boolean[] {false, true}) {
                SSLContext client = TestPki.hitlsContext(family, null, TestPki.trustRoot());
                SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.EC)),
                    TestPki.trustRoot());
                SSLSessionContext cache = client.getClientSessionContext();
                cache.setSessionCacheSize(switchVersion ? 2 : 1);
                String version = family + "v1.2";
                EnginePair first = pair(client, server, 101, version);
                first.handshake();
                first.close(first.client);

                EnginePair pending = pair(client, server, 101, version);
                pending.client.setEnableSessionCreation(false);
                pending.client.beginHandshake();
                EnginePair other = switchVersion ? pair(client, server, 101, family + "v1.3")
                    : pair(client, server, 102, version);
                other.handshake();
                other.close(other.client);
                pending.handshake();
                pending.close(pending.client);
                SSLSession last = pending.client.getSession();
                assertSame(last, cache.getSession(last.getId()));
                assertFalse(other.client.getSession().isValid());
                EnginePair next = pair(client, server, 101, version);
                next.client.setEnableSessionCreation(false);
                next.handshake();
                next.close(next.client);
            }
        }
    }

    @Test
    public void invalidatedOfferIsNotPublishedAfterResumption() throws Exception {
        checkDiscardedOffer(false);
        checkDiscardedOffer(true);
    }

    private static void checkDiscardedOffer(boolean expire) throws Exception {
        SSLContext client = clientContext();
        SSLContext server = serverContext();
        EnginePair first = pair(client, server, 101, "TLSv1.2");
        first.handshake();
        SSLSession original = first.client.getSession();
        first.close(first.client);
        EnginePair pending = pair(client, server, 101, "TLSv1.2");
        pending.client.setEnableSessionCreation(false);
        pending.client.beginHandshake();
        if (expire) {
            Thread.sleep(1100);
            client.getClientSessionContext().setSessionTimeout(1);
            client.getClientSessionContext().setSessionTimeout(0);
        } else {
            original.invalidate();
        }
        pending.handshake();
        pending.close(pending.client);
        assertFalse(pending.client.getSession().isValid());
        assertNull(client.getClientSessionContext().getSession(original.getId()));
    }

    @Test
    public void serverEvictionAndShrinkAlsoRemoveTheNativeSession() throws Exception {
        for (String family : new String[] {"TLS", "DTLS"}) {
            for (int size : new int[] {1, 2}) {
                TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
                SSLContext client = TestPki.hitlsContext(family, null, trust.asArray());
                SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.EC)),
                    TestPki.trustRoot());
                String version = family + "v1.2";
                SSLSessionContext cache = server.getServerSessionContext();
                cache.setSessionCacheSize(size);
                EnginePair first = pair(client, server, 101, version);
                first.handshake();
                first.close(first.client);
                EnginePair second = pair(client, server, 102, version);
                second.handshake();
                second.close(second.client);
                cache.setSessionCacheSize(1);
                SSLSession evicted = first.server.getSession();
                SSLSession kept = second.server.getSession();
                assertNull(cache.getSession(evicted.getId()));
                assertSame(kept, cache.getSession(kept.getId()));
                EnginePair resume = pair(client, server, 102, version);
                resume.handshake();
                resume.close(resume.client);
                assertEquals(2, trust.serverChecks.get());
                assertFalse(evicted.isValid());
                EnginePair full = pair(client, server, 101, version);
                full.handshake();
                full.close(full.client);
                assertEquals(3, trust.serverChecks.get());
                assertFalse(kept.isValid());
                assertFalse(resume.server.getSession().isValid());
            }
        }
    }

    @Test
    public void expiredEntryDoesNotDisplaceAFreshSession() throws Exception {
        SSLContext client = clientContext();
        SSLContext server = serverContext();
        SSLSessionContext cache = client.getClientSessionContext();
        cache.setSessionCacheSize(2);
        cache.setSessionTimeout(2);
        EnginePair first = pair(client, server, 101, "TLSv1.2");
        first.handshake();
        first.close(first.client);
        Thread.sleep(1100);
        EnginePair second = pair(client, server, 102, "TLSv1.2");
        second.handshake();
        second.close(second.client);
        EnginePair resumed = pair(client, server, 101, "TLSv1.2");
        resumed.client.setEnableSessionCreation(false);
        resumed.handshake();
        resumed.close(resumed.client);
        Thread.sleep(1100);
        EnginePair last = pair(client, server, 103, "TLSv1.2");
        last.handshake();
        last.close(last.client);
        SSLSession fresh = second.client.getSession();
        assertSame(fresh, cache.getSession(fresh.getId()));
        assertTrue(last.client.getSession().isValid());
        assertFalse(resumed.client.getSession().isValid());
        EnginePair check = pair(client, server, 102, "TLSv1.2");
        check.client.setEnableSessionCreation(false);
        check.handshake();
        check.close(check.client);
    }

    @Test
    public void replacedClientViewIsNoLongerResumable() throws Exception {
        for (String protocol : TLS_PROTOCOLS) {
            SSLContext client = clientContext();
            SSLContext server = serverContext();
            EnginePair first = pair(client, server, 101, protocol);
            first.handshake();
            SSLSession old = first.client.getSession();
            first.close(first.client);
            EnginePair second = pair(client, server, 101, protocol);
            second.client.setEnableSessionCreation(false);
            second.handshake();
            SSLSession current = second.client.getSession();
            second.close(second.client);
            assertTrue(current.isValid());
            assertFalse(old.isValid());
            current.invalidate();
            assertFalse(old.isValid());
            assertNull(client.getClientSessionContext().getSession(old.getId()));
        }
    }

    @Test
    public void replacingAClientSessionDropsItsPreviousId() throws Exception {
        SSLContext client = clientContext();
        SSLContext server = serverContext();
        EnginePair first = pair(client, server, 4433);
        first.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        first.handshake();
        SSLSession old = first.client.getSession();
        first.close(first.client);
        EnginePair second = pair(client, server, 4433);
        second.client.setEnabledProtocols(new String[] {"TLSv1.3"});
        second.handshake();
        SSLSession current = second.client.getSession();
        second.close(second.client);
        SSLSessionContext cache = client.getClientSessionContext();
        assertNull(cache.getSession(old.getId()));
        assertFalse(old.isValid());
        old.invalidate();
        assertSame(current, cache.getSession(current.getId()));
    }

    @Test
    public void shorteningServerTimeoutAppliesBeforeLookup() throws Exception {
        checkServerTimeoutChange(60, 2, "TLSv1.2", "DTLSv1.2", "TLSv1.3", "DTLSv1.3");
    }

    @Test
    public void extendingServerTimeoutKeepsLiveIds() throws Exception {
        checkServerTimeoutChange(2, 60, "TLSv1.2", "DTLSv1.2");
    }

    @Test
    public void shorteningTimeoutPreservesYoungerTickets() throws Exception {
        SSLContext client = clientContext();
        SSLContext server = serverContext();
        SSLSessionContext cache = server.getServerSessionContext();
        EnginePair old = pair(client, server, 4433, "TLSv1.3");
        old.handshake();
        old.close(old.client);
        Thread.sleep(1200);
        EnginePair young = pair(client, server, 4434, "TLSv1.3");
        young.handshake();
        young.close(young.client);
        cache.setSessionTimeout(1);
        assertFalse(old.server.getSession().isValid());
        assertTrue(young.server.getSession().isValid());
        EnginePair resumed = pair(client, server, 4434, "TLSv1.3");
        resumed.client.setEnableSessionCreation(false);
        resumed.handshake();
        resumed.close(resumed.client);
    }

    @Test
    public void extendingServerTimeoutCannotExtendIssuedTickets() throws Exception {
        checkServerTimeoutChange(2, 60, "TLSv1.3", "DTLSv1.3");
    }

    private static void checkServerTimeoutChange(int from, int to, String... protocols) throws Exception {
        List<EnginePair> retries = new ArrayList<>();
        List<SSLSession> originals = new ArrayList<>();
        List<TestPki.CountingTrustManager> checks = new ArrayList<>();
        for (String protocol : protocols) {
            String family = protocol.startsWith("DTLS") ? "DTLS" : "TLS";
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext client = TestPki.hitlsContext(family, null, trust.asArray());
            SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.EC)),
                TestPki.trustRoot());
            SSLSessionContext cache = server.getServerSessionContext();
            cache.setSessionTimeout(from);
            EnginePair first = pair(client, server, 4433, protocol);
            first.handshake();
            first.close(first.client);
            cache.setSessionTimeout(to);
            originals.add(first.server.getSession());
            retries.add(pair(client, server, 4433, protocol));
            checks.add(trust);
        }
        Thread.sleep(2200);
        for (int i = 0; i < protocols.length; i++) {
            EnginePair next = retries.get(i);
            next.handshake();
            boolean expired = to < from || protocols[i].endsWith("1.3");
            assertEquals(protocols[i], expired ? 2 : 1, checks.get(i).serverChecks.get());
            assertEquals(protocols[i], !expired, originals.get(i).isValid());
            assertTrue(protocols[i], next.server.getSession().isValid());
            next.close(next.client);
        }
    }

    @Test
    public void resumedServerReportsTheOriginalCertificate() throws Exception {
        TestPki.Identity ec = TestPki.issue(TestPki.intermediate("EC"), "EC-local", "EC",
            new String[] {"localhost"}, null, true);
        for (String protocol : new String[] {"TLSv1.2", "DTLSv1.2", "TLSv1.3", "DTLSv1.3"}) {
            String family = protocol.startsWith("DTLS") ? "DTLS" : "TLS";
            SSLContext client = TestPki.hitlsContext(family, null, TestPki.trustRoot());
            SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(ec, TestPki.server(TestPki.RSA)),
                TestPki.trustRoot());
            for (int i = 0; i < 3; i++) {
                EnginePair current = pair(client, server, 4433, protocol);
                if (protocol.endsWith("1.2")) {
                    current.client.setEnabledCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"});
                }
                current.client.setEnableSessionCreation(i == 0);
                current.handshake();
                SSLSession local = current.server.getSession();
                SSLSession remote = current.client.getSession();
                assertEquals(protocol, remote.getPeerCertificates()[0], local.getLocalCertificates()[0]);
                assertEquals(protocol, remote.getPeerPrincipal(), local.getLocalPrincipal());
                current.close(current.client);
            }
        }
    }

    @Test
    public void expiredSessionsAreNotResumed() throws Exception {
        // One pair where the client's context lets the session expire, one where the server's does.
        TestPki.CountingTrustManager[] trust = {
            new TestPki.CountingTrustManager(TestPki.trustRoot()),
            new TestPki.CountingTrustManager(TestPki.trustRoot()),
        };
        SSLContext[] clientContexts = new SSLContext[2];
        SSLContext[] serverContexts = new SSLContext[2];
        for (int i = 0; i < 2; i++) {
            clientContexts[i] = TestPki.hitlsContext("TLS", null, trust[i].asArray());
            serverContexts[i] = serverContext();
        }
        clientContexts[0].getClientSessionContext().setSessionTimeout(1);
        serverContexts[1].getServerSessionContext().setSessionTimeout(1);

        for (int i = 0; i < 2; i++) {
            EnginePair first = pair(clientContexts[i], serverContexts[i], 4433);
            first.handshake();
            first.close(first.client);
            EnginePair resumed = pair(clientContexts[i], serverContexts[i], 4433);
            resumed.handshake();
            resumed.close(resumed.client);
            assertEquals("pair " + i + ": resumed while fresh", 1, trust[i].serverChecks.get());
        }
        Thread.sleep(2500);
        for (int i = 0; i < 2; i++) {
            EnginePair late = pair(clientContexts[i], serverContexts[i], 4433);
            late.handshake();
            assertEquals("pair " + i + ": full handshake after the timeout", 2, trust[i].serverChecks.get());
            assertArrayEquals(new byte[] {1}, late.transfer(late.client, new byte[] {1}));
        }
    }

    @Test
    public void extendingTimeoutCannotReviveExpiredSessions() throws Exception {
        SSLContext client = clientContext();
        SSLContext server = serverContext();
        EnginePair first = pair(client, server, 4433);
        first.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        first.handshake();
        SSLSession original = first.client.getSession();
        SSLSession remote = first.server.getSession();
        first.close(first.client);
        Thread.sleep(1100);
        for (SSLSession session : new SSLSession[] {original, remote}) {
            SSLSessionContext cache = session.getSessionContext();
            assertSame(session, cache.getSession(session.getId()));
            cache.setSessionTimeout(1);
            assertNull(cache.getSession(session.getId()));
            cache.setSessionTimeout(0);
            assertFalse(session.isValid());
        }
    }

    @Test
    public void timeoutChangeScansPastAFreshEntry() throws Exception {
        HiTlsSessionContext cache = new HiTlsSessionContext(HiTlsFamily.TLS, false);
        HiTlsSession old = new HiTlsSession(cache, "localhost", 443, false);
        Thread.sleep(1100);
        HiTlsSession fresh = new HiTlsSession(cache, "localhost", 444, false);
        fresh.setId(new byte[] {1});
        cache.register(fresh, false);
        HiTlsSession resumed = new HiTlsSession(cache, "localhost", 443, false);
        resumed.inheritFrom(old);
        resumed.setId(new byte[] {2});
        cache.register(resumed, false);
        cache.setSessionTimeout(1);
        cache.setSessionTimeout(0);
        assertSame(fresh, cache.getSession(fresh.getId()));
        assertFalse(resumed.isValid());
        assertNull(cache.getSession(resumed.getId()));
    }

    @Test
    public void zeroCacheSizeStillExpiresSessions() throws Exception {
        // A cache size of 0 means "no count limit", not "never expire": the timeout must still
        // evict entries, otherwise the Java-side session table grows without bound on a server
        // configured with sessionCacheSize="0". The public getIds()/getSession() hide expired
        // entries, so the raw table size is read through reflection.
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
        SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
        SSLContext serverContext = serverContext();
        SSLSessionContext sessions = clientContext.getClientSessionContext();
        sessions.setSessionCacheSize(0);
        sessions.setSessionTimeout(1);
        assertEquals(0, sessions.getSessionCacheSize());

        EnginePair first = pair(clientContext, serverContext, 4433);
        first.handshake();
        first.close(first.client);
        assertEquals(1, sessionTableSize(sessions));

        Thread.sleep(2500);
        // The next handshake is a full one (the session expired); the trim() that register runs
        // must also evict the expired entry, not only refuse to resume it.
        EnginePair second = pair(clientContext, serverContext, 4433);
        second.handshake();
        second.close(second.client);
        assertEquals("full handshake after the timeout", 2, trust.serverChecks.get());
        assertEquals("the expired session must be evicted even with an unlimited cache size",
            1, sessionTableSize(sessions));
    }

    /** Number of entries in the raw {@code sessionsById} table, expired sessions included. */
    private static int sessionTableSize(SSLSessionContext context) throws Exception {
        java.lang.reflect.Field field = HiTlsSessionContext.class.getDeclaredField("sessionsById");
        field.setAccessible(true);
        return ((Map<?, ?>) field.get(context)).size();
    }

    @Test
    public void invalidatingAnOldSessionKeepsTheResumedOne() throws Exception {
        // A resumed session takes over the id of the session it resumes. Invalidating the session
        // object the application still holds from the first connection must not drop the entry of
        // the resumed session that now lives under that id.
        SSLContext clientContext = clientContext();
        SSLContext serverContext = serverContext();

        EnginePair first = pair(clientContext, serverContext, 4433);
        first.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        first.handshake();
        SSLSession firstSession = first.client.getSession();
        first.close(first.client);

        EnginePair second = pair(clientContext, serverContext, 4433);
        second.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        second.handshake();
        SSLSession secondSession = second.client.getSession();
        assertArrayEquals(firstSession.getId(), secondSession.getId());

        firstSession.invalidate();
        SSLSessionContext sessions = clientContext.getClientSessionContext();
        assertSame("the resumed session is still registered under the shared id", secondSession,
            sessions.getSession(secondSession.getId()));
        second.close(second.client);
        EnginePair third = pair(clientContext, serverContext, 4433);
        third.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        third.client.setEnableSessionCreation(false);
        third.handshake();
        third.close(third.client);
    }

    @Test
    public void invalidatingTheResumedClientSessionDropsItsHandle() throws Exception {
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
        SSLContext client = TestPki.hitlsContext("TLS", null, trust.asArray());
        SSLContext server = serverContext();
        for (int attempt = 0; attempt < 3; attempt++) {
            EnginePair connection = pair(client, server, 4433);
            connection.client.setEnabledProtocols(new String[] {"TLSv1.2"});
            connection.handshake();
            connection.close(connection.client);
            if (attempt == 1) {
                assertEquals(1, trust.serverChecks.get());
                connection.client.getSession().invalidate();
            }
        }
        assertEquals(2, trust.serverChecks.get());
    }

    @Test
    public void serverResumptionRequiresAnActiveCipherSuite() throws Exception {
        String first = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
        String second = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
        for (boolean dtls : new boolean[] {false, true}) {
            String family = dtls ? "DTLS" : "TLS";
            String[] protocols = {family + "v1.2"};
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext client = TestPki.hitlsContext(family, null, trust.asArray());
            SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.EC)),
                TestPki.trustRoot());
            // Change the server list, then narrow it with constraints, then resume the permitted session.
            String[] expected = {first, second, first, first};
            int[] checks = {1, 2, 3, 3};
            for (int i = 0; i < expected.length; i++) {
                EnginePair pair = dtls ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
                pair.client.setEnabledProtocols(protocols);
                pair.server.setEnabledProtocols(protocols);
                pair.client.setEnabledCipherSuites(new String[] {first, second});
                if (i < 2) {
                    pair.server.setEnabledCipherSuites(new String[] {expected[i]});
                } else {
                    SSLParameters params = pair.server.getSSLParameters();
                    params.setCipherSuites(new String[] {second, first});
                    params.setAlgorithmConstraints(new HiTlsEngineTest.RejectAlgorithms(second));
                    pair.server.setSSLParameters(params);
                }
                pair.handshake();
                assertEquals(family, expected[i], pair.server.getSession().getCipherSuite());
                assertEquals(family, expected[i], pair.client.getSession().getCipherSuite());
                assertEquals(family, checks[i], trust.serverChecks.get());
                pair.close(pair.client);
            }
        }
    }

    @Test
    public void serverInvalidationCoversAllViewsOfTheSameSessionId() throws Exception {
        for (boolean dtls : new boolean[] {false, true}) {
            String family = dtls ? "DTLS" : "TLS";
            String[] protocols = {family + "v1.2"};
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext client = TestPki.hitlsContext(family, null, trust.asArray());
            SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.EC)),
                TestPki.trustRoot());
            SSLSessionContext cache = server.getServerSessionContext();
            cache.setSessionCacheSize(0);
            SSLSession[] sessions = new SSLSession[3];
            for (int i = 0; i < sessions.length; i++) {
                EnginePair connection = dtls ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
                connection.client.setEnabledProtocols(protocols);
                connection.server.setEnabledProtocols(protocols);
                connection.handshake();
                sessions[i] = connection.server.getSession();
                connection.close(connection.client);
            }
            assertEquals(1, trust.serverChecks.get());
            assertArrayEquals(sessions[0].getId(), sessions[2].getId());
            assertSame(sessions[2], cache.getSession(sessions[0].getId()));
            sessions[0].invalidate();
            assertFalse(sessions[1].isValid());
            assertFalse(sessions[2].isValid());
            assertNull(cache.getSession(sessions[0].getId()));
            EnginePair next = dtls ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
            next.client.setEnabledProtocols(protocols);
            next.server.setEnabledProtocols(protocols);
            next.handshake();
            assertEquals(2, trust.serverChecks.get());
            next.close(next.client);
        }
    }

    @Test
    public void invalidatingAServerSessionPreventsResumption() throws Exception {
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
        SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
        SSLContext serverContext = serverContext();

        EnginePair first = pair(clientContext, serverContext, 4433);
        first.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        first.server.setEnabledProtocols(new String[] {"TLSv1.2"});
        first.handshake();
        assertEquals(1, trust.serverChecks.get());
        SSLSession serverSession = first.server.getSession();
        assertTrue(serverSession.getId().length > 0);
        first.close(first.client);

        serverSession.invalidate();

        EnginePair second = pair(clientContext, serverContext, 4433);
        second.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        second.server.setEnabledProtocols(new String[] {"TLSv1.2"});
        second.handshake();
        second.close(second.client);
        assertEquals("the invalidated server session must not resume", 2, trust.serverChecks.get());
    }

    @Test
    public void invalidatingADtls12ServerSessionPreventsResumption() throws Exception {
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
        SSLContext clientContext = TestPki.hitlsContext("DTLS", null, trust.asArray());
        SSLContext serverContext =
            TestPki.hitlsContext("DTLS", TestPki.keyManagers(TestPki.server(TestPki.EC)), TestPki.trustRoot());

        EnginePair first = EnginePair.dtls(clientContext, serverContext);
        first.client.setEnabledProtocols(new String[] {"DTLSv1.2"});
        first.server.setEnabledProtocols(new String[] {"DTLSv1.2"});
        first.handshake();
        assertEquals(1, trust.serverChecks.get());
        SSLSession serverSession = first.server.getSession();
        assertTrue(serverSession.getId().length > 0);
        first.close(first.client);

        serverSession.invalidate();

        EnginePair second = EnginePair.dtls(clientContext, serverContext);
        second.client.setEnabledProtocols(new String[] {"DTLSv1.2"});
        second.server.setEnabledProtocols(new String[] {"DTLSv1.2"});
        second.handshake();
        second.close(second.client);
        assertEquals("the invalidated server session must not resume", 2, trust.serverChecks.get());
    }

    @Test
    public void ticketResumptionRequiresTheIssuingServerSession() throws Exception {
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
        SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
        SSLContext serverContext = serverContext();

        EnginePair first = pair(clientContext, serverContext, 4433);
        first.client.setEnabledProtocols(new String[] {"TLSv1.3"});
        first.server.setEnabledProtocols(new String[] {"TLSv1.3"});
        first.handshake();
        assertEquals(1, trust.serverChecks.get());
        SSLSession serverSession = first.server.getSession();
        first.close(first.client);

        serverSession.invalidate();

        EnginePair second = pair(clientContext, serverContext, 4433);
        second.client.setEnabledProtocols(new String[] {"TLSv1.3"});
        second.server.setEnabledProtocols(new String[] {"TLSv1.3"});
        second.handshake();
        second.close(second.client);
        assertEquals(2, trust.serverChecks.get());
        EnginePair third = pair(clientContext, serverContext, 4433, "TLSv1.3");
        third.client.setEnableSessionCreation(false);
        third.handshake();
        third.close(third.client);
        assertEquals(2, trust.serverChecks.get());
    }

    // ---- the "Default" context ---------------------------------------------------------------

    private static Map<String, String> setProperties(Map<String, String> values) {
        Map<String, String> previous = new HashMap<>();
        for (Map.Entry<String, String> entry : values.entrySet()) {
            previous.put(entry.getKey(), System.getProperty(entry.getKey()));
            if (entry.getValue() == null) {
                System.clearProperty(entry.getKey());
            } else {
                System.setProperty(entry.getKey(), entry.getValue());
            }
        }
        return previous;
    }

    private File store(String name, TestPki.Identity identity, java.security.cert.X509Certificate trusted)
            throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        if (identity != null) {
            keyStore.setKeyEntry("key", identity.key, TestPki.PASSWORD, identity.chain);
        }
        if (trusted != null) {
            keyStore.setCertificateEntry("ca", trusted);
        }
        File file = temporaryFolder.newFile(name);
        try (OutputStream out = new FileOutputStream(file)) {
            keyStore.store(out, TestPki.PASSWORD);
        }
        return file;
    }

    @Test
    public void defaultContextReadsTheStandardProperties() throws Exception {
        TestPki.Identity identity = TestPki.server(TestPki.EC);
        Map<String, String> properties = new HashMap<>();
        properties.put("javax.net.ssl.keyStore", store("keys.p12", identity, null).getPath());
        properties.put("javax.net.ssl.keyStoreType", "PKCS12");
        properties.put("javax.net.ssl.keyStorePassword", new String(TestPki.PASSWORD));
        properties.put("javax.net.ssl.keyStoreProvider", null);
        properties.put("javax.net.ssl.trustStore", store("trust.p12", null, TestPki.root().certificate).getPath());
        properties.put("javax.net.ssl.trustStoreType", "PKCS12");
        properties.put("javax.net.ssl.trustStorePassword", new String(TestPki.PASSWORD));
        properties.put("javax.net.ssl.trustStoreProvider", null);
        Map<String, String> previous = setProperties(properties);
        try {
            SSLContext context = SSLContext.getInstance("Default", HITLS);
            try {
                context.init(null, null, null);
                fail("the default context is already initialized");
            } catch (KeyManagementException e) {
                // expected
            }
            EnginePair pair = EnginePair.tls(context, context);
            pair.handshake();
            assertArrayEquals(identity.chain, pair.client.getSession().getPeerCertificates());
            assertArrayEquals(new byte[] {4, 2}, pair.transfer(pair.server, new byte[] {4, 2}));
        } finally {
            setProperties(previous);
        }
    }

    @Test
    public void defaultContextWithoutKeyStore() throws Exception {
        Map<String, String> properties = new HashMap<>();
        properties.put("javax.net.ssl.keyStore", null);
        Map<String, String> previous = setProperties(properties);
        try {
            // Usable as a client; as a server it has nothing to present.
            SSLContext context = SSLContext.getInstance("Default", HITLS);
            SSLException failure = EnginePair.tls(clientContext(), context).handshakeExpectingFailure();
            assertTrue(failure.toString(), failure.getMessage().contains("no certificate"));
            assertNotNull(context.getSocketFactory());
            assertNotNull(context.getClientSessionContext());
        } finally {
            setProperties(previous);
        }
    }

    // ---- provider order ----------------------------------------------------------------------

    @Test
    public void providerAheadOfTheJdkProviders() throws Exception {
        TestPki.Identity identity = TestPki.server(TestPki.EC);
        TestPki.Identity clientIdentity = TestPki.client(TestPki.RSA);
        String curve = "X9.62 prime192v2";
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC", "SunEC");
        parameters.init(new ECGenParameterSpec(curve));
        ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
        Provider provider = Security.getProvider(HITLS);
        Provider[] before = Security.getProviders();
        int originalPosition = Arrays.asList(before).indexOf(provider) + 1;
        Provider originalTls = SSLContext.getInstance("TLS").getProvider();
        Security.removeProvider(HITLS);
        try {
            Security.insertProviderAt(provider, 1);
            assertSame(provider, SSLContext.getInstance("TLS").getProvider());
            assertSame(provider, SSLContext.getInstance("TLSv1.3").getProvider());
            assertSame(provider, SSLContext.getInstance("DTLS").getProvider());
            if (Security.getProvider("SunJSSE") != null) {
                assertTls12RsaInterop(HITLS, "SunJSSE");
                assertTls12RsaInterop("SunJSSE", HITLS);
            }

            DisabledAlgorithms.Parsed curves = DisabledAlgorithms.parse("include jdk.disabled.namedCurves",
                "X9.62 c2tnb191v1, " + curve + ", Unavailable Curve");
            assertTrue(curves.disables("X9.62 c2tnb191v1"));
            assertTrue(curves.disables("Unavailable Curve"));
            assertFalse(curves.permitsCurve(spec));
            assertFalse(DisabledAlgorithms.parse(curve).permitsCurve(spec));

            // Key stores, key managers and trust managers are the JDK's, built while this provider is asked
            // first for every algorithm they need.
            SSLContext serverContext = SSLContext.getInstance("TLS");
            serverContext.init(TestPki.keyManagers(identity), TestPki.trustRoot(), null);
            SSLContext clientContext = SSLContext.getInstance("TLS");
            clientContext.init(TestPki.keyManagers(clientIdentity), TestPki.trustRoot(), null);
            for (String protocol : TLS_PROTOCOLS) {
                EnginePair pair = EnginePair.tls(clientContext, serverContext);
                pair.client.setEnabledProtocols(new String[] {protocol});
                pair.server.setNeedClientAuth(true);
                pair.handshake();
                assertEquals(protocol, pair.client.getSession().getProtocol());
                assertArrayEquals(protocol, identity.chain, pair.client.getSession().getPeerCertificates());
                assertArrayEquals(protocol, clientIdentity.chain, pair.server.getSession().getPeerCertificates());
                assertArrayEquals(new byte[] {9}, pair.transfer(pair.client, new byte[] {9}));
            }
        } finally {
            Security.removeProvider(HITLS);
            Security.insertProviderAt(provider, originalPosition);
        }
        assertArrayEquals(before, Security.getProviders());
        assertSame(originalTls, SSLContext.getInstance("TLS").getProvider());
    }

    private static void assertTls12RsaInterop(String client, String server) throws Exception {
        SSLContext clientContext = TestPki.context("TLS", client, null, TestPki.trustRoot());
        SSLContext serverContext = TestPki.context("TLS", server,
            TestPki.keyManagers(TestPki.server(TestPki.RSA)), TestPki.trustRoot());
        EnginePair pair = EnginePair.tls(clientContext, serverContext);
        pair.client.setEnabledProtocols(new String[] {"TLSv1.2"});
        pair.server.setEnabledProtocols(new String[] {"TLSv1.2"});
        pair.handshake();
        assertTrue(pair.client.getSession().getCipherSuite().startsWith("TLS_ECDHE_RSA_"));
        assertArrayEquals(new byte[] {1}, pair.transfer(pair.client, new byte[] {1}));
        assertArrayEquals(new byte[] {2}, pair.transfer(pair.server, new byte[] {2}));
        pair.close(pair.client);
    }
}
