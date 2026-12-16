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
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertificateException;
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
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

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
        assertSame("the resumed session is still registed under the shared id", secondSession,
            sessions.getSession(secondSession.getId()));
    }

    @Test
    public void invalidatingAServerSessionPreventsResumption() throws Exception {
        // A server session also lives in the cache inside openHiTLS. invalidate() must drop it
        // there too, otherwise the peer can resume it and skip the trust manager. TLS 1.2 resumes
        // by session id, which is exactly the id the native cache is keyed by.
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
        Provider provider = Security.getProvider(HITLS);
        Security.removeProvider(HITLS);
        Security.insertProviderAt(provider, 1);
        try {
            assertSame(provider, SSLContext.getInstance("TLS").getProvider());
            assertSame(provider, SSLContext.getInstance("TLSv1.3").getProvider());
            assertSame(provider, SSLContext.getInstance("DTLS").getProvider());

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
            Security.addProvider(provider);
        }
        assertNotSame(provider, SSLContext.getInstance("TLS").getProvider());
    }
}
