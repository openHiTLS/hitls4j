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
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmConstraints;
import java.security.AlgorithmParameters;
import java.security.CryptoPrimitive;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAPublicKey;
import java.security.spec.DSAPublicKeySpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.InvalidParameterSpecException;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

/** TLS 1.3 and TLS 1.2 through {@link SSLEngine}, both ends on openHiTLS. */
public class HiTlsEngineTest extends BaseTest {
    private static final String TLS13 = "TLSv1.3";
    private static final String TLS12 = "TLSv1.2";

    private static SSLContext serverContext(TestPki.Identity... identities) {
        return TestPki.hitlsContext("TLS", TestPki.keyManagers(identities), TestPki.trustRoot());
    }

    private static SSLContext clientContext(TestPki.Identity... identities) {
        KeyManager[] keyManagers = identities.length == 0 ? null : TestPki.keyManagers(identities);
        return TestPki.hitlsContext("TLS", keyManagers, TestPki.trustRoot());
    }

    private static EnginePair pair(String protocol) {
        EnginePair pair = EnginePair.tls(clientContext(), serverContext(TestPki.server(TestPki.EC)));
        if (protocol != null) {
            pair.client.setEnabledProtocols(new String[] {protocol});
        }
        return pair;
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

    private static boolean hasCause(Throwable error, Class<? extends Throwable> type) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (type.isInstance(t)) {
                return true;
            }
        }
        return false;
    }

    // ---- handshake ---------------------------------------------------------------------------

    @Test
    public void tls13Handshake() throws Exception {
        EnginePair pair = pair(null);
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.client.getHandshakeStatus());
        assertEquals("NONE", pair.client.getSession().getProtocol());
        assertEquals("SSL_NULL_WITH_NULL_NULL", pair.client.getSession().getCipherSuite());
        assertNull(pair.client.getHandshakeSession());

        pair.handshake();

        SSLSession clientSession = pair.client.getSession();
        SSLSession serverSession = pair.server.getSession();
        assertEquals(TLS13, clientSession.getProtocol());
        assertEquals(TLS13, serverSession.getProtocol());
        assertEquals("TLS_AES_256_GCM_SHA384", clientSession.getCipherSuite());
        assertEquals(clientSession.getCipherSuite(), serverSession.getCipherSuite());
        assertTrue(clientSession.isValid());
        assertTrue(serverSession.isValid());
        assertEquals("localhost", clientSession.getPeerHost());
        assertEquals(4433, clientSession.getPeerPort());
        assertNull(pair.client.getHandshakeSession());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.client.getHandshakeStatus());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.server.getHandshakeStatus());

        X509Certificate[] expected = TestPki.server(TestPki.EC).chain;
        assertArrayEquals(expected, clientSession.getPeerCertificates());
        assertArrayEquals(expected, serverSession.getLocalCertificates());
        assertEquals(expected[0].getSubjectX500Principal(), clientSession.getPeerPrincipal());
        assertEquals(expected[0].getSubjectX500Principal(), serverSession.getLocalPrincipal());
        assertNull(clientSession.getLocalCertificates());
        try {
            serverSession.getPeerCertificates();
            fail("the client did not authenticate");
        } catch (SSLPeerUnverifiedException e) {
            // expected
        }

        assertRoundTrip(pair, 1);
        assertRoundTrip(pair, 1000);
        pair.close(pair.client);
        assertTrue(pair.client.isInboundDone() && pair.client.isOutboundDone());
        assertTrue(pair.server.isInboundDone() && pair.server.isOutboundDone());
    }

    @Test
    public void tls12Handshake() throws Exception {
        EnginePair pair = pair(TLS12);
        pair.handshake();
        assertEquals(TLS12, pair.client.getSession().getProtocol());
        assertEquals(TLS12, pair.server.getSession().getProtocol());
        assertEquals("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", pair.client.getSession().getCipherSuite());
        assertEquals("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", pair.server.getSession().getCipherSuite());
        assertArrayEquals(TestPki.server(TestPki.EC).chain, pair.client.getSession().getPeerCertificates());
        assertTrue(pair.client.getSession().getId().length > 0);
        assertTrue(pair.server.getSession().getId().length > 0);
        assertRoundTrip(pair, 1);
        assertRoundTrip(pair, 1000);
        pair.close(pair.server);
        assertTrue(pair.client.isInboundDone() && pair.client.isOutboundDone());
        assertTrue(pair.server.isInboundDone() && pair.server.isOutboundDone());
    }

    @Test
    public void serverLimitedToTls12() throws Exception {
        EnginePair pair = pair(null);
        pair.server.setEnabledProtocols(new String[] {TLS12});
        pair.handshake();
        assertEquals(TLS12, pair.client.getSession().getProtocol());
        assertEquals(TLS12, pair.server.getSession().getProtocol());
        assertRoundTrip(pair, 100);
    }

    @Test
    public void tls12ContextDoesNotEnableTls13() throws Exception {
        SSLContext clientContext = TestPki.hitlsContext(TLS12, null, TestPki.trustRoot());
        EnginePair pair = EnginePair.tls(clientContext, serverContext(TestPki.server(TestPki.EC)));
        assertArrayEquals(new String[] {TLS12}, pair.client.getEnabledProtocols());
        assertArrayEquals(new String[] {TLS13, TLS12}, pair.client.getSupportedProtocols());
        pair.handshake();
        assertEquals(TLS12, pair.server.getSession().getProtocol());
    }

    @Test
    public void noCommonProtocolVersion() throws Exception {
        EnginePair pair = pair(TLS13);
        pair.server.setEnabledProtocols(new String[] {TLS12});
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), failure instanceof SSLHandshakeException);
        // A server limited to TLS 1.2 fails on the cipher suites, one that knows TLS 1.3 on the version.
        SSLException atClient = pair.deliverAlert(pair.server);
        assertTrue(atClient.getMessage(), atClient.getMessage().contains("received alert"));
        // A failed engine stays failed.
        assertTrue(pair.server.isInboundDone());
        assertTrue(pair.client.isInboundDone());
        assertFalse(pair.client.getSession().isValid());
    }

    @Test
    public void rsaServerCertificate() throws Exception {
        SSLContext serverContext = serverContext(TestPki.server(TestPki.RSA));
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = EnginePair.tls(clientContext(), serverContext);
            pair.client.setEnabledProtocols(new String[] {protocol});
            pair.handshake();
            assertEquals(protocol, pair.client.getSession().getProtocol());
            assertArrayEquals(TestPki.server(TestPki.RSA).chain, pair.client.getSession().getPeerCertificates());
            if (TLS12.equals(protocol)) {
                assertEquals("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", pair.client.getSession().getCipherSuite());
            }
            assertRoundTrip(pair, 5000);
        }
    }

    @Test
    public void serverPicksCertificateByClientCapabilities() throws Exception {
        // Both key types are installed; the cipher suite decides which chain is sent.
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC), TestPki.server(TestPki.RSA));
        EnginePair rsa = EnginePair.tls(clientContext(), serverContext);
        rsa.client.setEnabledCipherSuites(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
        rsa.handshake();
        assertArrayEquals(TestPki.server(TestPki.RSA).chain, rsa.client.getSession().getPeerCertificates());
        assertArrayEquals(TestPki.server(TestPki.RSA).chain, rsa.server.getSession().getLocalCertificates());

        EnginePair ec = EnginePair.tls(clientContext(), serverContext);
        ec.client.setEnabledCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"});
        ec.handshake();
        assertArrayEquals(TestPki.server(TestPki.EC).chain, ec.client.getSession().getPeerCertificates());
        assertArrayEquals(TestPki.server(TestPki.EC).chain, ec.server.getSession().getLocalCertificates());
    }

    @Test
    public void everySupportedCipherSuite() throws Exception {
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC), TestPki.server(TestPki.RSA));
        SSLContext clientContext = clientContext();
        String[] suites = serverContext.getSupportedSSLParameters().getCipherSuites();
        assertTrue("suites: " + Arrays.toString(suites), suites.length >= 12);
        StringBuilder failures = new StringBuilder();
        for (String suite : suites) {
            try {
                EnginePair pair = EnginePair.tls(clientContext, serverContext);
                pair.client.setEnabledCipherSuites(new String[] {suite});
                pair.server.setEnabledCipherSuites(new String[] {suite});
                pair.handshake();
                assertEquals(suite, pair.client.getSession().getCipherSuite());
                assertEquals(suite, pair.server.getSession().getCipherSuite());
                assertEquals(suite.contains("_WITH_") ? TLS12 : TLS13, pair.client.getSession().getProtocol());
                for (int length : new int[] {1, 15, 16, 17, 16383, 16384, 16385, 40000}) {
                    assertRoundTrip(pair, length);
                }
                pair.close(pair.client);
            } catch (Exception | AssertionError e) {
                failures.append('\n').append(suite).append(": ").append(e);
            }
        }
        assertEquals("", failures.toString());
    }

    @Test
    public void defaultCipherSuitesAreSupportedAndOrdered() throws Exception {
        SSLContext context = clientContext();
        List<String> supported = Arrays.asList(context.getSupportedSSLParameters().getCipherSuites());
        String[] defaults = context.getDefaultSSLParameters().getCipherSuites();
        assertTrue(defaults.length > 0);
        assertTrue(supported.containsAll(Arrays.asList(defaults)));
        assertEquals("TLS_AES_256_GCM_SHA384", defaults[0]);
        for (String suite : defaults) {
            assertFalse(suite, suite.contains("_CBC_"));
            assertFalse(suite, suite.startsWith("TLS_RSA_"));
        }
        SSLEngine engine = context.createSSLEngine();
        assertArrayEquals(defaults, engine.getEnabledCipherSuites());
        assertArrayEquals(supported.toArray(new String[0]), engine.getSupportedCipherSuites());
    }

    @Test
    public void serverCipherSuitePreference() throws Exception {
        String[] clientOrder = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"};
        String[] serverOrder = {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"};

        EnginePair serverDecides = pair(null);
        serverDecides.client.setEnabledCipherSuites(clientOrder);
        serverDecides.server.setEnabledCipherSuites(serverOrder);
        assertTrue(serverDecides.server.getSSLParameters().getUseCipherSuitesOrder());
        serverDecides.handshake();
        assertEquals("TLS_AES_256_GCM_SHA384", serverDecides.server.getSession().getCipherSuite());

        EnginePair clientDecides = pair(null);
        clientDecides.client.setEnabledCipherSuites(clientOrder);
        clientDecides.server.setEnabledCipherSuites(serverOrder);
        SSLParameters parameters = clientDecides.server.getSSLParameters();
        parameters.setUseCipherSuitesOrder(false);
        clientDecides.server.setSSLParameters(parameters);
        clientDecides.handshake();
        assertEquals("TLS_AES_128_GCM_SHA256", clientDecides.server.getSession().getCipherSuite());
    }

    @Test
    public void noCommonCipherSuite() throws Exception {
        EnginePair pair = pair(null);
        pair.client.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        pair.server.setEnabledCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384"});
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), failure instanceof SSLHandshakeException);
        SSLException atClient = pair.deliverAlert(pair.server);
        assertTrue(atClient.getMessage(), atClient.getMessage().contains("handshake_failure"));
    }

    @Test
    public void serverWithoutCertificate() throws Exception {
        SSLContext serverContext = TestPki.hitlsContext("TLS", null, TestPki.trustRoot());
        EnginePair pair = EnginePair.tls(clientContext(), serverContext);
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), failure instanceof SSLHandshakeException);
        assertTrue(failure.getMessage(), failure.getMessage().contains("no certificate"));
        SSLException atClient = pair.deliverAlert(pair.server);
        assertTrue(atClient.getMessage(), atClient.getMessage().contains("handshake_failure"));
    }

    // ---- trust -------------------------------------------------------------------------------

    @Test
    public void untrustedServerIsRejected() throws Exception {
        SSLContext clientContext = TestPki.hitlsContext("TLS", null,
            TestPki.trustManagers(TestPki.otherRoot().certificate));
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = EnginePair.tls(clientContext, serverContext(TestPki.server(TestPki.EC)));
            pair.client.setEnabledProtocols(new String[] {protocol});
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(failure.toString(), failure instanceof SSLHandshakeException);
            assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
            SSLException atServer = pair.deliverAlert(pair.client);
            assertTrue(atServer.getMessage(), atServer.getMessage().contains("unknown_ca"));
        }
    }

    @Test
    public void expiredServerCertificateIsRejected() throws Exception {
        EnginePair pair = EnginePair.tls(clientContext(), serverContext(TestPki.expiredServer()));
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
        SSLException atServer = pair.deliverAlert(pair.client);
        assertTrue(atServer.getMessage(), atServer.getMessage().contains("certificate_expired"));
    }

    @Test
    public void contextWithoutTrustManagersTrustsNothing() throws Exception {
        SSLContext clientContext = TestPki.hitlsContext("TLS", null, new TrustManager[0]);
        EnginePair pair = EnginePair.tls(clientContext, serverContext(TestPki.server(TestPki.EC)));
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
    }

    @Test
    public void endpointIdentification() throws Exception {
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
        TrustManager[][] trustManagerKinds = {TestPki.trustRoot(), TestPki.plainTrustManagers(TestPki.trustRoot())};
        for (TrustManager[] trustManagers : trustManagerKinds) {
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trustManagers);
            for (String host : new String[] {"localhost", "LOCALHOST", "127.0.0.1", "a.test.hitls4j.example"}) {
                EnginePair pair = new EnginePair(clientContext.createSSLEngine(host, 443),
                    serverContext.createSSLEngine(), false);
                SSLParameters parameters = pair.client.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                pair.client.setSSLParameters(parameters);
                assertEquals("HTTPS", pair.client.getSSLParameters().getEndpointIdentificationAlgorithm());
                pair.handshake();
                assertRoundTrip(pair, 10);
            }
            for (String host : new String[] {"other.example.org", "127.0.0.2", "a.b.test.hitls4j.example",
                "test.hitls4j.example"}) {
                EnginePair pair = new EnginePair(clientContext.createSSLEngine(host, 443),
                    serverContext.createSSLEngine(), false);
                SSLParameters parameters = pair.client.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                pair.client.setSSLParameters(parameters);
                SSLException failure = pair.handshakeExpectingFailure();
                assertTrue(host + ": " + failure, hasCause(failure, CertificateException.class));
                SSLException atServer = pair.deliverAlert(pair.client);
                assertTrue(atServer.getMessage(), atServer.getMessage().contains("received alert"));
            }
            // Without an identification algorithm the name is not looked at.
            EnginePair unchecked = new EnginePair(clientContext.createSSLEngine("other.example.org", 443),
                serverContext.createSSLEngine(), false);
            unchecked.handshake();
        }
    }

    // ---- client authentication ---------------------------------------------------------------

    @Test
    public void clientCertificateMatchesRequestedSignatureSchemes() throws Exception {
        assertClientSelectsRsa(new RejectAlgorithms("EC"), TLS12, TLS13, "DTLSv1.2", "DTLSv1.3");
    }

    @Test
    public void clientCertificateFallsBackToRsaForIncompatibleCurve() throws Exception {
        assertClientSelectsRsa(new RejectAlgorithms("ecdsa_secp256r1_sha256"), TLS13, "DTLSv1.3");
    }

    private static EnginePair withRestrictedClientKey(String protocol, TestPki.Identity... identities) {
        boolean dtls = protocol.startsWith("DTLS");
        String family = dtls ? "DTLS" : "TLS";
        SSLContext client = TestPki.hitlsContext(family, TestPki.keyManagers("SunX509", identities),
            TestPki.trustRoot());
        SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.EC)),
            TestPki.trustRoot());
        EnginePair pair = dtls ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
        pair.client.setEnabledProtocols(new String[] {protocol});
        restrict(pair.client, rejectKey(identities[0].leaf().getPublicKey()));
        return pair;
    }

    @Test
    public void restrictedClientCertificateIsOmitted() throws Exception {
        TestPki.Identity rsa = TestPki.client(TestPki.RSA);
        for (String protocol : new String[] {TLS12, TLS13, "DTLSv1.2", "DTLSv1.3"}) {
            EnginePair pair = withRestrictedClientKey(protocol, rsa);
            pair.server.setWantClientAuth(true);
            pair.handshake();
            assertNull(protocol, pair.client.getSession().getLocalCertificates());
            assertNull(protocol, pair.client.getSession().getLocalPrincipal());
            assertThrows(SSLPeerUnverifiedException.class, () -> pair.server.getSession().getPeerCertificates());
            assertRoundTrip(pair, 100);
            pair.close(pair.client);

            EnginePair required = withRestrictedClientKey(protocol, rsa);
            required.server.setNeedClientAuth(true);
            SSLException failure = required.handshakeExpectingFailure();
            assertTrue(protocol, failure instanceof SSLHandshakeException);
            SSLException alert = required.deliverAlert(required.server);
            assertTrue(alert.getMessage(), alert.getMessage().contains("received alert"));
        }
    }

    @Test
    public void restrictedClientKeyFallsBackToAnotherKeyType() throws Exception {
        TestPki.Identity rsa = TestPki.client(TestPki.RSA);
        for (String protocol : new String[] {TLS12, TLS13, "DTLSv1.2", "DTLSv1.3"}) {
            EnginePair pair = withRestrictedClientKey(protocol, TestPki.client(TestPki.EC), rsa);
            pair.server.setNeedClientAuth(true);
            pair.handshake();
            assertArrayEquals(protocol, rsa.chain, pair.server.getSession().getPeerCertificates());
            assertArrayEquals(protocol, rsa.chain, pair.client.getSession().getLocalCertificates());
            pair.close(pair.client);
        }
    }

    private static void assertClientSelectsRsa(AlgorithmConstraints constraints, String... protocols) throws Exception {
        TestPki.Authority issuer = TestPki.intermediate(TestPki.RSA);
        TestPki.Identity rsa = TestPki.client(TestPki.RSA);
        TestPki.Identity ec = TestPki.issue(issuer, "client", TestPki.EC, null, null, true);
        for (String protocol : protocols) {
            boolean dtls = protocol.startsWith("DTLS");
            String family = dtls ? "DTLS" : "TLS";
            SSLContext client = TestPki.hitlsContext(family, TestPki.keyManagers("SunX509", ec, rsa),
                TestPki.trustRoot());
            SSLContext server = TestPki.hitlsContext(family, TestPki.keyManagers(TestPki.server(TestPki.RSA)),
                TestPki.trustManagers(issuer.certificate));
            EnginePair pair = dtls ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
            pair.client.setEnabledProtocols(new String[] {protocol});
            pair.server.setNeedClientAuth(true);
            restrict(pair.server, constraints);
            pair.handshake();
            assertArrayEquals(protocol, rsa.chain, pair.server.getSession().getPeerCertificates());
            assertArrayEquals(protocol, rsa.chain, pair.client.getSession().getLocalCertificates());
            pair.close(pair.client);
        }
    }

    @Test
    public void clientAuthenticationRequired() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            for (String keyAlgorithm : new String[] {TestPki.EC, TestPki.RSA}) {
                TestPki.Identity clientIdentity = TestPki.client(keyAlgorithm);
                EnginePair pair = EnginePair.tls(clientContext(clientIdentity),
                    serverContext(TestPki.server(TestPki.EC)));
                pair.client.setEnabledProtocols(new String[] {protocol});
                pair.server.setNeedClientAuth(true);
                assertTrue(pair.server.getNeedClientAuth());
                assertFalse(pair.server.getWantClientAuth());
                pair.handshake();
                assertEquals(protocol, pair.server.getSession().getProtocol());
                assertArrayEquals(clientIdentity.chain, pair.server.getSession().getPeerCertificates());
                assertArrayEquals(clientIdentity.chain, pair.client.getSession().getLocalCertificates());
                assertEquals(clientIdentity.leaf().getSubjectX500Principal(),
                    pair.server.getSession().getPeerPrincipal());
                assertRoundTrip(pair, 100);
            }
        }
    }

    @Test
    public void clientAuthenticationRequiredButMissing() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = pair(protocol);
            pair.server.setNeedClientAuth(true);
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(protocol + ": " + failure, failure instanceof SSLHandshakeException);
            SSLException atClient = pair.deliverAlert(pair.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("received alert"));
        }
    }

    @Test
    public void clientAuthenticationOptional() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair without = pair(protocol);
            without.server.setWantClientAuth(true);
            assertTrue(without.server.getWantClientAuth());
            without.handshake();
            try {
                without.server.getSession().getPeerCertificates();
                fail("the client has no certificate");
            } catch (SSLPeerUnverifiedException e) {
                // expected
            }
            assertNull(without.client.getSession().getLocalCertificates());
            assertRoundTrip(without, 100);

            TestPki.Identity clientIdentity = TestPki.client(TestPki.EC);
            EnginePair with = EnginePair.tls(clientContext(clientIdentity),
                serverContext(TestPki.server(TestPki.EC)));
            with.client.setEnabledProtocols(new String[] {protocol});
            with.server.setWantClientAuth(true);
            with.handshake();
            assertArrayEquals(clientIdentity.chain, with.server.getSession().getPeerCertificates());
        }
    }

    @Test
    public void untrustedClientIsRejected() throws Exception {
        TestPki.Identity stranger = TestPki.issue(TestPki.otherRoot(), "stranger", TestPki.EC, null, null, true);
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = EnginePair.tls(clientContext(stranger), serverContext(TestPki.server(TestPki.EC)));
            pair.client.setEnabledProtocols(new String[] {protocol});
            pair.server.setNeedClientAuth(true);
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(protocol + ": " + failure, hasCause(failure, CertificateException.class));
            SSLException atClient = pair.deliverAlert(pair.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("unknown_ca"));
        }
    }

    // ---- ALPN --------------------------------------------------------------------------------

    @Test
    public void applicationProtocolNegotiation() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = pair(protocol);
            setAlpn(pair.client, "h2", "http/1.1");
            setAlpn(pair.server, "http/1.1", "h2");
            assertArrayEquals(new String[] {"h2", "http/1.1"},
                PlatformApi.getApplicationProtocols(pair.client.getSSLParameters()));
            assertNull(((HiTlsEngine) pair.client).getApplicationProtocol());
            pair.handshake();
            // The server's order wins.
            assertEquals("http/1.1", ((HiTlsEngine) pair.server).getApplicationProtocol());
            assertEquals("http/1.1", ((HiTlsEngine) pair.client).getApplicationProtocol());
            assertRoundTrip(pair, 10);
        }
    }

    @Test
    public void applicationProtocolNotNegotiated() throws Exception {
        EnginePair onlyClient = pair(null);
        setAlpn(onlyClient.client, "h2");
        onlyClient.handshake();
        assertEquals("", ((HiTlsEngine) onlyClient.client).getApplicationProtocol());
        assertEquals("", ((HiTlsEngine) onlyClient.server).getApplicationProtocol());

        EnginePair onlyServer = pair(null);
        setAlpn(onlyServer.server, "h2");
        onlyServer.handshake();
        assertEquals("", ((HiTlsEngine) onlyServer.client).getApplicationProtocol());
        assertEquals("", ((HiTlsEngine) onlyServer.server).getApplicationProtocol());
    }

    @Test
    public void applicationProtocolMismatch() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = pair(protocol);
            setAlpn(pair.client, "h2");
            setAlpn(pair.server, "http/1.1");
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(failure.toString(), failure instanceof SSLHandshakeException);
            SSLException atClient = pair.deliverAlert(pair.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("no_application_protocol"));
        }
    }

    @Test
    public void applicationProtocolSelector() throws Exception {
        EnginePair pair = pair(null);
        setAlpn(pair.client, "a", "b", "c");
        final HiTlsEngine server = (HiTlsEngine) pair.server;
        server.setHandshakeApplicationProtocolSelector((engine, offered) -> {
            assertSame(server, engine);
            assertEquals(Arrays.asList("a", "b", "c"), offered);
            assertNotNull(engine.getHandshakeSession());
            return "c";
        });
        assertNotNull(server.getHandshakeApplicationProtocolSelector());
        pair.handshake();
        assertEquals("c", server.getApplicationProtocol());
        assertEquals("c", ((HiTlsEngine) pair.client).getApplicationProtocol());

        EnginePair declined = pair(null);
        setAlpn(declined.client, "a");
        ((HiTlsEngine) declined.server).setHandshakeApplicationProtocolSelector((engine, offered) -> "");
        declined.handshake();
        assertEquals("", ((HiTlsEngine) declined.client).getApplicationProtocol());

        EnginePair refused = pair(null);
        setAlpn(refused.client, "a");
        ((HiTlsEngine) refused.server).setHandshakeApplicationProtocolSelector((engine, offered) -> null);
        refused.handshakeExpectingFailure();
        SSLException atClient = refused.deliverAlert(refused.server);
        assertTrue(atClient.getMessage(), atClient.getMessage().contains("no_application_protocol"));
    }

    // ---- SNI ---------------------------------------------------------------------------------

    private static List<SNIServerName> requestedNames(SSLEngine engine) {
        return ((ExtendedSSLSession) engine.getSession()).getRequestedServerNames();
    }

    @Test
    public void serverNameIndication() throws Exception {
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
        for (String protocol : new String[] {TLS13, TLS12}) {
            // Derived from the peer host.
            EnginePair derived = new EnginePair(clientContext().createSSLEngine("www.test.hitls4j.example", 443),
                serverContext.createSSLEngine(), false);
            derived.client.setEnabledProtocols(new String[] {protocol});
            derived.handshake();
            List<SNIServerName> expected =
                Collections.<SNIServerName>singletonList(new SNIHostName("www.test.hitls4j.example"));
            assertEquals(expected, requestedNames(derived.server));
            assertEquals(expected, requestedNames(derived.client));
            assertEquals(expected, derived.client.getSSLParameters().getServerNames());

            // No name for a host without a dot.
            EnginePair local = pair(protocol);
            local.handshake();
            assertTrue(requestedNames(local.server).isEmpty());

            // Set explicitly and checked by a matcher on the server.
            EnginePair matched = pair(protocol);
            SSLParameters clientParameters = matched.client.getSSLParameters();
            clientParameters.setServerNames(
                Collections.<SNIServerName>singletonList(new SNIHostName("api.test.hitls4j.example")));
            matched.client.setSSLParameters(clientParameters);
            SSLParameters serverParameters = matched.server.getSSLParameters();
            serverParameters.setSNIMatchers(
                Collections.<SNIMatcher>singletonList(SNIHostName.createSNIMatcher("api\\.test\\..*")));
            matched.server.setSSLParameters(serverParameters);
            matched.handshake();
            assertEquals(Collections.<SNIServerName>singletonList(new SNIHostName("api.test.hitls4j.example")),
                requestedNames(matched.server));

            // An explicitly empty list switches the extension off.
            EnginePair none = new EnginePair(clientContext().createSSLEngine("www.test.hitls4j.example", 443),
                serverContext.createSSLEngine(), false);
            none.client.setEnabledProtocols(new String[] {protocol});
            SSLParameters noNames = none.client.getSSLParameters();
            noNames.setServerNames(Collections.<SNIServerName>emptyList());
            none.client.setSSLParameters(noNames);
            none.handshake();
            assertTrue(requestedNames(none.server).isEmpty());
        }
    }

    @Test
    public void serverNameRejectedByMatcher() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = new EnginePair(clientContext().createSSLEngine("www.test.hitls4j.example", 443),
                serverContext(TestPki.server(TestPki.EC)).createSSLEngine(), false);
            pair.client.setEnabledProtocols(new String[] {protocol});
            SSLParameters serverParameters = pair.server.getSSLParameters();
            serverParameters.setSNIMatchers(
                Collections.<SNIMatcher>singletonList(SNIHostName.createSNIMatcher("api\\..*")));
            pair.server.setSSLParameters(serverParameters);
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(failure.toString(), failure instanceof SSLHandshakeException);
            SSLException atClient = pair.deliverAlert(pair.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("unrecognized_name"));
        }
    }

    // ---- sessions ----------------------------------------------------------------------------

    @Test
    public void applicationDataDoesNotAccessTheSession() throws Exception {
        EnginePair pair = pair(TLS13);
        pair.handshake();
        SSLSession client = pair.client.getSession();
        SSLSession server = pair.server.getSession();
        long sent = client.getLastAccessedTime();
        long received = server.getLastAccessedTime();
        Thread.sleep(30);
        assertRoundTrip(pair, 5);
        assertEquals(sent, client.getLastAccessedTime());
        assertEquals(received, server.getLastAccessedTime());
        pair.close(pair.client);
    }

    @Test
    public void peerAlgorithmsReflectCertificateRequest() throws Exception {
        for (String protocol : new String[] {TLS12, TLS13, "DTLSv1.2", "DTLSv1.3"}) {
            boolean dtls = protocol.startsWith("DTLS");
            String family = dtls ? "DTLS" : "TLS";
            for (boolean request : new boolean[] {false, true}) {
                SSLContext clientContext = TestPki.hitlsContext(family, null, TestPki.trustRoot());
                SSLContext serverContext = TestPki.hitlsContext(family,
                    TestPki.keyManagers(TestPki.server(TestPki.EC)), TestPki.trustRoot());
                EnginePair pair = dtls ? EnginePair.dtls(clientContext, serverContext)
                    : EnginePair.tls(clientContext, serverContext);
                pair.client.setEnabledProtocols(new String[] {protocol});
                pair.server.setEnabledProtocols(new String[] {protocol});
                pair.server.setWantClientAuth(request);
                pair.handshake();
                ExtendedSSLSession client = (ExtendedSSLSession) pair.client.getSession();
                String[] algorithms = client.getPeerSupportedSignatureAlgorithms();
                assertEquals(protocol, request, Arrays.asList(algorithms).contains("SHA256withECDSA"));
                if (!request) {
                    assertEquals(0, algorithms.length);
                }
                pair.close(pair.client);
            }
        }
    }

    private static void assertTlsRecords(String protocol, List<byte[]> packets, int limit) {
        for (byte[] packet : packets) {
            for (int i = 0; i < packet.length;) {
                assertTrue(protocol + " split header", packet.length - i >= 5);
                int size = 5 + ((packet[i + 3] & 255) << 8) + (packet[i + 4] & 255);
                assertTrue(protocol + " record " + size, size <= limit);
                i += size;
                assertTrue(protocol + " split record", i <= packet.length);
            }
        }
    }

    @Test
    public void maximumPacketSizeLimitsTlsRecords() throws Exception {
        for (String protocol : new String[] {TLS12, TLS13}) {
            EnginePair pair = pair(protocol);
            List<byte[]> records = new ArrayList<>();
            pair.toClient.captureTo(records);
            pair.toServer.captureTo(records);
            for (SSLEngine engine : new SSLEngine[] {pair.client, pair.server}) {
                SSLParameters parameters = engine.getSSLParameters();
                PlatformApi.setMaximumPacketSize(parameters, 900);
                org.junit.Assume.assumeTrue(PlatformApi.getMaximumPacketSize(parameters) == 900);
                engine.setSSLParameters(parameters);
            }
            pair.handshake();
            assertRoundTrip(pair, 4096);
            assertTlsRecords(protocol, records, 900);
            assertEquals(900, PlatformApi.getMaximumPacketSize(pair.client.getSSLParameters()));
            pair.close(pair.client);
        }
    }

    @Test
    public void sessionResumption() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.RSA));

            EnginePair first = EnginePair.tls(clientContext, serverContext);
            first.client.setEnabledProtocols(new String[] {protocol});
            first.handshake();
            assertEquals(1, trust.serverChecks.get());
            long fullHandshakeBytes = first.toClient.bytes;
            SSLSession firstSession = first.client.getSession();
            assertRoundTrip(first, 100);
            first.close(first.client);

            EnginePair second = EnginePair.tls(clientContext, serverContext);
            second.client.setEnabledProtocols(new String[] {protocol});
            second.handshake();
            assertEquals(protocol + ": the trust manager is not asked again", 1, trust.serverChecks.get());
            assertTrue(protocol + ": resumed " + second.toClient.bytes + " vs full " + fullHandshakeBytes,
                second.toClient.bytes < fullHandshakeBytes / 2);
            SSLSession resumed = second.client.getSession();
            assertEquals(protocol, resumed.getProtocol());
            assertEquals(firstSession.getCipherSuite(), resumed.getCipherSuite());
            assertArrayEquals(TestPki.server(TestPki.RSA).chain, resumed.getPeerCertificates());
            assertEquals(firstSession.getCreationTime(), resumed.getCreationTime());
            if (TLS12.equals(protocol)) {
                assertArrayEquals(firstSession.getId(), resumed.getId());
            }
            assertRoundTrip(second, 100);
            second.close(second.server);

            // A different peer does not get the session.
            EnginePair other = new EnginePair(clientContext.createSSLEngine("localhost", 4434),
                serverContext.createSSLEngine(), false);
            other.client.setEnabledProtocols(new String[] {protocol});
            other.handshake();
            assertEquals(2, trust.serverChecks.get());
        }
    }

    @Test
    public void resumedSessionKeepsClientIdentity() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            TestPki.CountingTrustManager serverTrust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext serverContext = TestPki.hitlsContext("TLS",
                TestPki.keyManagers(TestPki.server(TestPki.EC)), serverTrust.asArray());
            SSLContext clientContext = clientContext(TestPki.client(TestPki.EC));

            EnginePair first = EnginePair.tls(clientContext, serverContext);
            first.client.setEnabledProtocols(new String[] {protocol});
            first.server.setNeedClientAuth(true);
            first.handshake();
            assertEquals(1, serverTrust.clientChecks.get());
            first.close(first.client);

            EnginePair second = EnginePair.tls(clientContext, serverContext);
            second.client.setEnabledProtocols(new String[] {protocol});
            second.server.setNeedClientAuth(true);
            second.handshake();
            assertEquals(protocol, 1, serverTrust.clientChecks.get());
            // A ticket carries the client's own certificate, not the chain it was sent with.
            assertEquals(TestPki.client(TestPki.EC).leaf(), second.server.getSession().getPeerCertificates()[0]);
            assertArrayEquals(TestPki.client(TestPki.EC).chain, second.client.getSession().getLocalCertificates());
        }
    }

    @Test
    public void resumptionKeepsEndpointIdentification() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
            // Which identification each connection asks for, and how often the trust manager has run after it.
            Object[][] steps = {
                {null, 1},      // full handshake, certificate not matched against the host name
                {"HTTPS", 2},   // must not reuse that session
                {"https", 2},   // resumes the session that went through HTTPS identification
                {null, 2},      // a connection without identification can resume anything
                {"LDAPS", 3},   // another algorithm is another check
            };
            for (Object[] step : steps) {
                EnginePair pair = EnginePair.tls(clientContext, serverContext);
                pair.client.setEnabledProtocols(new String[] {protocol});
                SSLParameters parameters = pair.client.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm((String) step[0]);
                pair.client.setSSLParameters(parameters);
                pair.handshake();
                assertEquals(protocol + " " + step[0], step[1], trust.serverChecks.get());
                pair.close(pair.client);
            }

            // The case this is about: a session with a server whose certificate does not match its name.
            SSLContext lenient = clientContext();
            EnginePair unchecked = new EnginePair(lenient.createSSLEngine("other.hitls4j.example", 443),
                serverContext.createSSLEngine(), false);
            unchecked.client.setEnabledProtocols(new String[] {protocol});
            unchecked.handshake();
            unchecked.close(unchecked.client);
            EnginePair checked = new EnginePair(lenient.createSSLEngine("other.hitls4j.example", 443),
                serverContext.createSSLEngine(), false);
            checked.client.setEnabledProtocols(new String[] {protocol});
            SSLParameters parameters = checked.client.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            checked.client.setSSLParameters(parameters);
            SSLException failure = checked.handshakeExpectingFailure();
            assertTrue(protocol + ": " + failure, hasCause(failure, CertificateException.class));
        }
    }

    @Test
    public void repeatedEndpointIdentificationResumption() throws Exception {
        // The identification algorithm must survive resumption independently of the peer chain,
        // which a resumed handshake already carries. Otherwise consecutive "HTTPS" connections
        // alternate between resume and full handshake instead of resuming every time after the
        // first.
        for (String protocol : new String[] {TLS13, TLS12}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
            for (int i = 0; i < 3; i++) {
                EnginePair pair = EnginePair.tls(clientContext, serverContext);
                pair.client.setEnabledProtocols(new String[] {protocol});
                SSLParameters parameters = pair.client.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                pair.client.setSSLParameters(parameters);
                pair.handshake();
                pair.close(pair.client);
            }
            // Only the first connection runs the trust manager; the other two resume the session.
            assertEquals(protocol + ": the trust manager must run only once", 1, trust.serverChecks.get());
        }
    }

    @Test
    public void resumptionKeepsTheServerName() throws Exception {
        String[] defaults = null;
        String[] only12 = {TLS12};
        String[] only13 = {TLS13};
        // Protocols of the client, protocols of the server, and whether a session set up under a
        // server name can be resumed.
        Object[][] scenarios = {
            {only13, defaults, true},
            {only12, only12, true},
            {defaults, only12, true},
            // A server that would also do TLS 1.3 leaves the acknowledgement of the name out of its
            // TLS 1.2 ServerHello. The stack of a client limited to TLS 1.2 then keeps no name with
            // the session, and on resumption it would send the name of the session.
            {only12, defaults, false},
        };
        String[] names = {"a.test.hitls4j.example", "b.test.hitls4j.example", "b.test.hitls4j.example", null, null};
        for (Object[] scenario : scenarios) {
            String[] clientProtocols = (String[]) scenario[0];
            String[] serverProtocols = (String[]) scenario[1];
            boolean resumableUnderName = (Boolean) scenario[2];
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
            int fullHandshakes = 0;
            for (int step = 0; step < names.length; step++) {
                String label = "client " + (clientProtocols == null ? "defaults" : clientProtocols[0])
                    + ", server " + (serverProtocols == null ? "defaults" : serverProtocols[0]) + ", step " + step;
                EnginePair pair = EnginePair.tls(clientContext, serverContext);
                if (clientProtocols != null) {
                    pair.client.setEnabledProtocols(clientProtocols);
                }
                if (serverProtocols != null) {
                    pair.server.setEnabledProtocols(serverProtocols);
                }
                TestPki.RecordingSniMatcher matcher = new TestPki.RecordingSniMatcher();
                SSLParameters serverParameters = pair.server.getSSLParameters();
                serverParameters.setSNIMatchers(Collections.<SNIMatcher>singletonList(matcher));
                pair.server.setSSLParameters(serverParameters);
                if (names[step] != null) {
                    SSLParameters parameters = pair.client.getSSLParameters();
                    parameters.setServerNames(
                        Collections.<SNIServerName>singletonList(new SNIHostName(names[step])));
                    pair.client.setSSLParameters(parameters);
                }
                pair.handshake();

                // The name changes at steps 1 and 3; step 2 repeats a name, step 4 repeats "no name".
                boolean resumed = step == 4 || (step == 2 && resumableUnderName);
                if (!resumed) {
                    fullHandshakes++;
                }
                assertEquals(label, fullHandshakes, trust.serverChecks.get());
                assertEquals(label, names[step], matcher.seen);
                pair.close(pair.client);
            }
        }
    }

    @Test
    public void sessionWithoutClientCertificateDoesNotSatisfyNeedClientAuth() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            for (boolean clientHasCertificate : new boolean[] {false, true}) {
                String label = protocol + (clientHasCertificate ? ", client with certificate" : ", anonymous client");
                TestPki.Identity identity = TestPki.client(TestPki.EC);
                SSLContext clientContext = clientHasCertificate ? clientContext(identity) : clientContext();
                SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));

                // A session set up while the server did not ask for a certificate ...
                EnginePair anonymous = EnginePair.tls(clientContext, serverContext);
                anonymous.client.setEnabledProtocols(new String[] {protocol});
                anonymous.handshake();
                anonymous.close(anonymous.client);

                // ... is offered to a server engine that needs one. Depending on the protocol version the
                // stack falls back to a full handshake or refuses the offer; it never resumes.
                boolean authenticated = false;
                for (int attempt = 0; attempt < 2 && !authenticated; attempt++) {
                    EnginePair strict = EnginePair.tls(clientContext, serverContext);
                    strict.client.setEnabledProtocols(new String[] {protocol});
                    strict.server.setNeedClientAuth(true);
                    try {
                        strict.handshake();
                    } catch (SSLException e) {
                        // The server gave up; its alert makes the client drop the session it offered.
                        strict.deliverAlert(strict.server);
                        continue;
                    }
                    assertTrue(label + ": completed without a client certificate", clientHasCertificate);
                    assertArrayEquals(label, identity.chain, strict.server.getSession().getPeerCertificates());
                    authenticated = true;
                }
                assertEquals(label, clientHasCertificate, authenticated);
            }
        }
    }

    @Test
    public void brokenConnectionInvalidatesItsSession() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
            EnginePair pair = EnginePair.tls(clientContext, serverContext);
            pair.client.setEnabledProtocols(new String[] {protocol});
            pair.handshake();
            SSLSession clientSession = pair.client.getSession();
            SSLSession serverSession = pair.server.getSession();
            assertTrue(clientSession.isValid());

            ByteBuffer net = ByteBuffer.allocate(serverSession.getPacketBufferSize());
            pair.server.wrap(ByteBuffer.wrap(random(100, 5)), net);
            net.flip();
            net.put(net.limit() - 1, (byte) (net.get(net.limit() - 1) ^ 0x01));
            try {
                pair.client.unwrap(net, ByteBuffer.allocate(clientSession.getApplicationBufferSize()));
                fail("the record was tampered with");
            } catch (SSLException e) {
                // expected
            }
            assertFalse(protocol, clientSession.isValid());
            assertNull(protocol, clientContext.getClientSessionContext().getSession(clientSession.getId()));
            pair.deliverAlert(pair.client);
            assertFalse(protocol, serverSession.isValid());

            EnginePair next = EnginePair.tls(clientContext, serverContext);
            next.client.setEnabledProtocols(new String[] {protocol});
            next.handshake();
            assertEquals(protocol + ": full handshake after the failure", 2, trust.serverChecks.get());
        }
    }

    @Test
    public void invalidatedSessionIsNotResumed() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));

            EnginePair first = EnginePair.tls(clientContext, serverContext);
            first.client.setEnabledProtocols(new String[] {protocol});
            first.handshake();
            SSLSession session = first.client.getSession();
            assertSame(clientContext.getClientSessionContext(), session.getSessionContext());
            assertTrue(session.isValid());
            session.invalidate();
            assertFalse(session.isValid());

            EnginePair second = EnginePair.tls(clientContext, serverContext);
            second.client.setEnabledProtocols(new String[] {protocol});
            second.handshake();
            assertEquals(protocol, 2, trust.serverChecks.get());
        }
    }

    @Test
    public void sessionCreationDisabled() throws Exception {
        SSLContext clientContext = clientContext();
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));

        EnginePair refused = EnginePair.tls(clientContext, serverContext);
        refused.client.setEnableSessionCreation(false);
        assertFalse(refused.client.getEnableSessionCreation());
        try {
            refused.handshake();
            fail("there is no session to resume");
        } catch (SSLHandshakeException e) {
            // expected
        }

        EnginePair first = EnginePair.tls(clientContext, serverContext);
        first.handshake();
        first.close(first.client);
        EnginePair resumed = EnginePair.tls(clientContext, serverContext);
        resumed.client.setEnableSessionCreation(false);
        resumed.handshake();
        assertRoundTrip(resumed, 10);
    }

    @Test
    public void sessionValues() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();
        SSLSession session = pair.client.getSession();
        session.putValue("key", "value");
        assertEquals("value", session.getValue("key"));
        assertArrayEquals(new String[] {"key"}, session.getValueNames());
        session.removeValue("key");
        assertNull(session.getValue("key"));
        assertTrue(session.getApplicationBufferSize() >= 16384);
        assertTrue(session.getPacketBufferSize() >= 16384 + 5 + 256);
        assertTrue(session.getCreationTime() <= System.currentTimeMillis());
        assertTrue(session.getLastAccessedTime() >= session.getCreationTime());
    }

    // ---- data transfer -----------------------------------------------------------------------

    private static void assertRecordDoesNotFit(SSLEngine engine, ByteBuffer dst) throws SSLException {
        ByteBuffer src = ByteBuffer.wrap(new byte[] {1});
        int start = dst.position();
        SSLEngineResult result = engine.wrap(src, dst);
        assertEquals(Status.BUFFER_OVERFLOW, result.getStatus());
        assertEquals(HandshakeStatus.NEED_WRAP, result.getHandshakeStatus());
        assertEquals(0, result.bytesConsumed());
        assertEquals(0, result.bytesProduced());
        assertEquals(0, src.position());
        assertEquals(start, dst.position());
    }

    @Test
    public void wrapKeepsQueuedRecordsWhenTheFirstDoesNotFit() throws Exception {
        for (String protocol : new String[] {TLS12, TLS13}) {
            EnginePair pair = pair(protocol);
            pair.client.beginHandshake();
            assertRecordDoesNotFit(pair.client, ByteBuffer.allocateDirect(7));
            pair.handshake();
            pair.client.closeOutbound();
            assertRecordDoesNotFit(pair.client, ByteBuffer.wrap(new byte[10], 3, 7));
            pair.close(pair.client);
        }
    }

    @Test
    public void largeHandshakeProducesOnlyWholeRecordsPerWrap() throws Exception {
        String[] names = new String[810];
        Arrays.setAll(names, i -> "server" + i + ".example.org");
        TestPki.Identity large = TestPki.issue(TestPki.intermediate(TestPki.EC), "localhost", TestPki.EC,
            names, null, true);
        for (String protocol : new String[] {TLS12, TLS13}) {
            EnginePair pair = EnginePair.tls(clientContext(), serverContext(large));
            pair.client.setEnabledProtocols(new String[] {protocol});
            List<byte[]> packets = new ArrayList<>();
            pair.toClient.captureTo(packets);
            pair.handshake();
            int limit = pair.server.getSession().getPacketBufferSize();
            assertTrue(pair.toClient.bytes > limit);
            assertTlsRecords(protocol, packets, limit);
            assertRoundTrip(pair, 100);
            pair.close(pair.client);
        }
    }

    @Test
    public void largeTransferInBothDirections() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = pair(protocol);
            pair.handshake();
            byte[] data = random(1 << 20, 7);
            assertArrayEquals(data, pair.transfer(pair.client, data));
            assertArrayEquals(data, pair.transfer(pair.server, data));
        }
    }

    @Test
    public void recordFramingAndBufferSizes() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();
        SSLSession session = pair.client.getSession();
        byte[] message = random(1000, 1);

        // wrap needs room for a whole record
        ByteBuffer small = ByteBuffer.allocate(100);
        SSLEngineResult result = pair.client.wrap(ByteBuffer.wrap(message), small);
        assertEquals(Status.BUFFER_OVERFLOW, result.getStatus());
        assertEquals(0, result.bytesConsumed());
        assertEquals(0, result.bytesProduced());

        ByteBuffer net = ByteBuffer.allocate(2 * session.getPacketBufferSize());
        ByteBuffer src = ByteBuffer.wrap(message);
        result = pair.client.wrap(src, net);
        assertEquals(Status.OK, result.getStatus());
        assertEquals(message.length, result.bytesConsumed());
        int firstRecord = net.position();
        assertEquals(firstRecord, result.bytesProduced());
        result = pair.client.wrap(ByteBuffer.wrap(message, 0, 10), net);
        assertEquals(Status.OK, result.getStatus());
        int total = net.position();
        net.flip();

        ByteBuffer app = ByteBuffer.allocate(session.getApplicationBufferSize());
        // an incomplete record is not touched
        for (int available : new int[] {0, 1, 4, 5, firstRecord - 1}) {
            ByteBuffer partial = net.duplicate();
            partial.limit(available);
            result = pair.server.unwrap(partial, app);
            assertEquals("with " + available + " bytes", Status.BUFFER_UNDERFLOW, result.getStatus());
            assertEquals(0, result.bytesConsumed());
            assertEquals(0, partial.position());
        }
        // a destination that is too small is reported without consuming anything
        result = pair.server.unwrap(net, ByteBuffer.allocate(10));
        assertEquals(Status.BUFFER_OVERFLOW, result.getStatus());
        assertEquals(0, result.bytesConsumed());
        assertEquals(0, net.position());

        // one record per call
        result = pair.server.unwrap(net, app);
        assertEquals(Status.OK, result.getStatus());
        assertEquals(firstRecord, result.bytesConsumed());
        assertEquals(message.length, result.bytesProduced());
        result = pair.server.unwrap(net, app);
        assertEquals(Status.OK, result.getStatus());
        assertEquals(total - firstRecord, result.bytesConsumed());
        assertEquals(10, result.bytesProduced());
        assertFalse(net.hasRemaining());
        app.flip();
        byte[] received = new byte[app.remaining()];
        app.get(received);
        assertArrayEquals(message, Arrays.copyOf(received, message.length));
        assertArrayEquals(Arrays.copyOf(message, 10), Arrays.copyOfRange(received, message.length, received.length));

        // nothing to read
        result = pair.server.unwrap(ByteBuffer.allocate(0), app);
        assertEquals(Status.BUFFER_UNDERFLOW, result.getStatus());
    }

    @Test
    public void cbcWrapDoesNotReserveUnneededPadding() throws Exception {
        String suite = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256";
        EnginePair pair = pair(TLS12);
        pair.client.setEnabledCipherSuites(new String[] {suite});
        pair.server.setEnabledCipherSuites(new String[] {suite});
        pair.handshake();
        assertEquals(suite, pair.client.getSession().getCipherSuite());

        // A 100-byte record needs 5 (header) + 100 + 16 (explicit IV) + 32 (SHA-256 MAC) + at most
        // 16 (padding plus its length byte) = 169 bytes. The old receiver-side bound of 256 padding
        // bytes made wrap() demand 100 + 5 + 16 + 32 + 256 = 409 and fail here with BUFFER_OVERFLOW.
        byte[] message = random(100, 1);
        ByteBuffer net = ByteBuffer.allocate(200);
        SSLEngineResult result = pair.client.wrap(ByteBuffer.wrap(message), net);
        assertEquals(Status.OK, result.getStatus());
        assertEquals(message.length, result.bytesConsumed());
    }

    @Test
    public void packetBufferSizeFitsTheLargestRecord() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();
        SSLSession session = pair.client.getSession();
        // The engine accepts records whose body is up to 2^14 + 2048 bytes; an application that
        // sizes its network buffer from getPacketBufferSize() must be able to hold one, or it
        // would stall on BUFFER_UNDERFLOW with a buffer that cannot grow.
        assertTrue("packet buffer " + session.getPacketBufferSize(),
            session.getPacketBufferSize() >= 5 + 16384 + 2048);
    }

    @Test
    public void scatteringUnwrapDrainsOneRecordAcrossManyBuffers() throws Exception {
        for (String protocol : new String[] {TLS12, TLS13}) {
            EnginePair pair = pair(protocol);
            pair.handshake();
            for (int count : new int[] {63, 64, 65, 100}) {
                byte[] data = random(count, 7);
                ByteBuffer net = ByteBuffer.allocate(pair.client.getSession().getPacketBufferSize());
                assertEquals(count, pair.client.wrap(ByteBuffer.wrap(data), net).bytesConsumed());
                net.flip();
                ByteBuffer[] buffers = new ByteBuffer[count];
                Arrays.setAll(buffers, i -> ByteBuffer.allocate(1));
                SSLEngineResult result = pair.server.unwrap(net, buffers);
                assertEquals(Status.OK, result.getStatus());
                assertFalse(net.hasRemaining());
                assertEquals(count, result.bytesProduced());
                for (int i = 0; i < count; i++) {
                    assertEquals(data[i], buffers[i].get(0));
                }
                assertEquals(0, pair.server.unwrap(net, ByteBuffer.allocate(count)).bytesProduced());
            }
            pair.close(pair.client);
        }
    }

    @Test
    public void gatheringScatteringAndDirectBuffers() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = pair(protocol);
            pair.handshake();
            byte[] data = random(50000, 3);
            ByteBuffer direct = ByteBuffer.allocateDirect(30000);
            direct.put(data, 20, 30000).flip();
            ByteBuffer[] srcs = {
                ByteBuffer.wrap(data, 0, 20).slice(),
                direct,
                ByteBuffer.allocate(0),
                ByteBuffer.wrap(Arrays.copyOfRange(data, 30020, 50000)).asReadOnlyBuffer()
            };
            ByteBuffer net = ByteBuffer.allocateDirect(4 * pair.client.getSession().getPacketBufferSize());
            int consumed = 0;
            while (consumed < data.length) {
                SSLEngineResult result = pair.client.wrap(srcs, net);
                assertEquals(Status.OK, result.getStatus());
                assertTrue(result.bytesConsumed() > 0);
                consumed += result.bytesConsumed();
            }
            for (ByteBuffer src : srcs) {
                assertFalse(src.hasRemaining());
            }
            net.flip();

            ByteBuffer heap = ByteBuffer.allocate(20000);
            ByteBuffer offset = ByteBuffer.wrap(new byte[30100], 100, 30000).slice();
            ByteBuffer directDst = ByteBuffer.allocateDirect(20000);
            ByteBuffer[] dsts = {heap, ByteBuffer.allocate(0), offset, directDst};
            int produced = 0;
            ByteBuffer readOnlyNet = net.asReadOnlyBuffer();
            while (readOnlyNet.hasRemaining()) {
                SSLEngineResult result = pair.server.unwrap(readOnlyNet, dsts);
                assertEquals(Status.OK, result.getStatus());
                assertTrue(result.bytesConsumed() > 0);
                produced += result.bytesProduced();
            }
            assertEquals(data.length, produced);
            byte[] received = new byte[data.length];
            int position = 0;
            for (ByteBuffer dst : dsts) {
                dst.flip();
                int length = dst.remaining();
                dst.get(received, position, length);
                position += length;
            }
            assertEquals(data.length, position);
            assertArrayEquals(protocol, data, received);
        }
    }

    @Test
    public void heapBuffersWithoutAccessibleArray() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();
        byte[] data = random(3000, 11);
        ByteBuffer net = ByteBuffer.allocate(pair.client.getSession().getPacketBufferSize());
        SSLEngineResult result = pair.client.wrap(ByteBuffer.wrap(data).asReadOnlyBuffer(), net);
        assertEquals(data.length, result.bytesConsumed());
        net.flip();
        ByteBuffer app = ByteBuffer.allocate(pair.server.getSession().getApplicationBufferSize());
        result = pair.server.unwrap(net.asReadOnlyBuffer(), app);
        assertEquals(data.length, result.bytesProduced());
        app.flip();
        byte[] received = new byte[app.remaining()];
        app.get(received);
        assertArrayEquals(data, received);
    }

    @Test
    public void handshakeWithDirectBuffersAndCoalescedRecords() throws Exception {
        // The whole flight of a peer is handed over in one buffer, as a socket read would.
        EnginePair pair = EnginePair.tls(clientContext(TestPki.client(TestPki.RSA)),
            serverContext(TestPki.server(TestPki.RSA)));
        pair.server.setNeedClientAuth(true);
        ByteBuffer toServer = ByteBuffer.allocateDirect(1 << 16);
        ByteBuffer toClient = ByteBuffer.allocateDirect(1 << 16);
        ByteBuffer app = ByteBuffer.allocateDirect(1 << 15);
        ByteBuffer empty = ByteBuffer.allocateDirect(0);
        pair.client.beginHandshake();
        pair.server.beginHandshake();
        boolean clientDone = false;
        boolean serverDone = false;
        for (int i = 0; i < 200 && !(clientDone && serverDone); i++) {
            SSLEngine engine = (i % 2 == 0) ? pair.client : pair.server;
            ByteBuffer out = engine == pair.client ? toServer : toClient;
            ByteBuffer in = engine == pair.client ? toClient : toServer;
            SSLEngineResult result = null;
            while (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                result = engine.wrap(empty, out);
                assertEquals(Status.OK, result.getStatus());
                if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                    break;
                }
            }
            if (result == null || result.getHandshakeStatus() != HandshakeStatus.FINISHED) {
                in.flip();
                while (in.hasRemaining() && engine.getHandshakeStatus() != HandshakeStatus.NEED_WRAP) {
                    result = engine.unwrap(in, app);
                    assertEquals(Status.OK, result.getStatus());
                    if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                        break;
                    }
                }
                in.compact();
            }
            if (result != null && result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                if (engine == pair.client) {
                    clientDone = true;
                } else {
                    serverDone = true;
                }
            }
        }
        assertTrue(clientDone && serverDone);
        assertEquals(TLS13, pair.client.getSession().getProtocol());
        assertEquals(0, app.position());
    }

    // ---- close and error handling ------------------------------------------------------------

    @Test
    public void closeSemantics() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();

        try {
            pair.server.closeInbound();
            fail("no close_notify was received");
        } catch (SSLException e) {
            // expected: truncation
        }

        EnginePair orderly = pair(null);
        orderly.handshake();
        orderly.client.closeOutbound();
        assertFalse(orderly.client.isOutboundDone());
        assertEquals(HandshakeStatus.NEED_WRAP, orderly.client.getHandshakeStatus());
        ByteBuffer net = ByteBuffer.allocate(orderly.client.getSession().getPacketBufferSize());
        SSLEngineResult result = orderly.client.wrap(ByteBuffer.wrap(new byte[10]), net);
        assertEquals(Status.CLOSED, result.getStatus());
        assertEquals(0, result.bytesConsumed());
        assertTrue(result.bytesProduced() > 0);
        assertTrue(orderly.client.isOutboundDone());
        result = orderly.client.wrap(ByteBuffer.wrap(new byte[10]), ByteBuffer.allocate(1 << 15));
        assertEquals(Status.CLOSED, result.getStatus());
        assertEquals(0, result.bytesProduced());

        net.flip();
        ByteBuffer app = ByteBuffer.allocate(orderly.server.getSession().getApplicationBufferSize());
        result = orderly.server.unwrap(net, app);
        assertEquals(Status.CLOSED, result.getStatus());
        assertEquals(0, result.bytesProduced());
        assertTrue(orderly.server.isInboundDone());
        orderly.server.closeInbound();
        // the answer to the peer's close_notify is waiting
        assertEquals(HandshakeStatus.NEED_WRAP, result.getHandshakeStatus());
        assertFalse(orderly.server.isOutboundDone());
        ByteBuffer reply = ByteBuffer.allocate(orderly.server.getSession().getPacketBufferSize());
        result = orderly.server.wrap(ByteBuffer.allocate(0), reply);
        assertEquals(Status.CLOSED, result.getStatus());
        assertTrue(orderly.server.isOutboundDone());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, orderly.server.getHandshakeStatus());
        result = orderly.server.unwrap(ByteBuffer.allocate(0), app);
        assertEquals(Status.CLOSED, result.getStatus());

        reply.flip();
        result = orderly.client.unwrap(reply, app);
        assertEquals(Status.CLOSED, result.getStatus());
        assertTrue(orderly.client.isInboundDone());
        orderly.client.closeInbound();
    }

    @Test
    public void closingDuringHandshakeDiscardsHandshakeSession() throws Exception {
        for (boolean outbound : new boolean[] {true, false}) {
            EnginePair pair = pair(TLS13);
            SSLEngine client = pair.client;
            client.beginHandshake();
            pair.flush(client);
            assertNotNull(client.getHandshakeSession());
            if (outbound) {
                client.closeOutbound();
            } else {
                assertThrows(SSLException.class, client::closeInbound);
            }
            assertNull(client.getHandshakeSession());
            client.closeOutbound();
            pair.flush(client);
            assertEquals(HandshakeStatus.NOT_HANDSHAKING, client.getHandshakeStatus());
            assertEquals(0, nativeConnection(client));
        }
    }

    @Test
    public void closedInputCannotStartAnImplicitHandshake() throws Exception {
        SSLEngine engine = pair(TLS13).client;
        engine.closeInbound();
        assertThrows(SSLException.class, engine::beginHandshake);
        SSLEngineResult result = engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(1 << 15));
        assertEquals(0, result.bytesProduced());
        assertNull(engine.getHandshakeSession());
        assertEquals(0, nativeConnection(engine));
    }

    @Test
    public void closeBeforeHandshake() throws Exception {
        SSLEngine engine = clientContext().createSSLEngine();
        engine.setUseClientMode(true);
        engine.closeOutbound();
        assertTrue(engine.isOutboundDone());
        SSLEngineResult result = engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(1 << 15));
        assertEquals(Status.CLOSED, result.getStatus());
        assertEquals(0, result.bytesProduced());
        engine.closeInbound();
        assertTrue(engine.isInboundDone());
    }

    @Test
    public void plaintextPeerIsRejected() throws Exception {
        SSLEngine server = serverContext(TestPki.server(TestPki.EC)).createSSLEngine();
        server.setUseClientMode(false);
        ByteBuffer request = ByteBuffer.wrap("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
            .getBytes(StandardCharsets.US_ASCII));
        try {
            server.unwrap(request, ByteBuffer.allocate(1 << 15));
            fail("not a TLS record");
        } catch (SSLException e) {
            // expected
        }
        assertTrue(server.isInboundDone());
    }

    @Test
    public void corruptedRecordIsRejected() throws Exception {
        for (String protocol : new String[] {TLS13, TLS12}) {
            EnginePair pair = pair(protocol);
            pair.handshake();
            ByteBuffer net = ByteBuffer.allocate(pair.client.getSession().getPacketBufferSize());
            pair.client.wrap(ByteBuffer.wrap(random(100, 5)), net);
            net.flip();
            net.put(net.limit() - 1, (byte) (net.get(net.limit() - 1) ^ 0x01));
            try {
                pair.server.unwrap(net, ByteBuffer.allocate(pair.server.getSession().getApplicationBufferSize()));
                fail("the record was tampered with");
            } catch (SSLException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("bad_record_mac"));
            }
            assertTrue(pair.server.isInboundDone());
            SSLException atClient = pair.deliverAlert(pair.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("bad_record_mac"));
        }
    }

    @Test
    public void engineStateChecks() throws Exception {
        SSLContext context = clientContext();
        SSLEngine undecided = context.createSSLEngine();
        try {
            undecided.beginHandshake();
            fail("mode not set");
        } catch (IllegalStateException e) {
            // expected
        }
        try {
            undecided.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(1 << 15));
            fail("mode not set");
        } catch (IllegalStateException e) {
            // expected
        }

        SSLEngine engine = context.createSSLEngine("localhost", 1);
        assertFalse(engine.getUseClientMode());
        engine.setUseClientMode(true);
        assertTrue(engine.getUseClientMode());
        assertNull(engine.getDelegatedTask());
        try {
            engine.setEnabledProtocols(new String[] {"SSLv3"});
            fail("unsupported protocol");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            engine.setEnabledCipherSuites(new String[] {"TLS_NULL_WITH_NULL_NULL"});
            fail("unsupported cipher suite");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            engine.setEnabledCipherSuites(null);
            fail("null cipher suites");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            engine.wrap((ByteBuffer) null, ByteBuffer.allocate(10));
            fail("null source");
        } catch (IllegalArgumentException e) {
            // expected
        }
        try {
            engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(10).asReadOnlyBuffer());
            fail("read-only destination");
        } catch (java.nio.ReadOnlyBufferException e) {
            // expected
        }
        engine.beginHandshake();
        assertEquals(HandshakeStatus.NEED_WRAP, engine.getHandshakeStatus());
        assertNotNull(engine.getHandshakeSession());
        try {
            engine.setUseClientMode(false);
            fail("handshake has begun");
        } catch (IllegalArgumentException e) {
            // expected
        }
        // beginHandshake on a running handshake changes nothing
        engine.beginHandshake();
        assertEquals(HandshakeStatus.NEED_WRAP, engine.getHandshakeStatus());
    }

    @Test
    public void enabledProtocolsAndSuitesMustOverlap() throws Exception {
        SSLEngine engine = clientContext().createSSLEngine("localhost", 1);
        engine.setUseClientMode(true);
        engine.setEnabledProtocols(new String[] {TLS13});
        engine.setEnabledCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"});
        try {
            engine.beginHandshake();
            fail("the only cipher suite does not belong to the only protocol");
        } catch (SSLHandshakeException e) {
            // expected
        }
    }

    @Test
    public void disabledAlgorithmsParseNamesCaseAndPattern() {
        DisabledAlgorithms.Parsed parsed =
            DisabledAlgorithms.parse("TLSv1.2, TLS_RSA_*, x25519, RSA keySize < 2048");
        // An exact name is kept in its standard spelling, whatever case the entry uses.
        assertEquals(new HashSet<>(Arrays.asList("TLSV1.2", "X25519")), parsed.names);
        // A wildcard entry is a pattern for whole cipher suite names, not a name.
        assertEquals(1, parsed.patterns.size());
        assertTrue(parsed.patterns.get(0).matcher("TLS_RSA_WITH_AES_128_GCM_SHA256").matches());
        assertFalse(parsed.patterns.get(0).matcher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").matches());
        assertFalse(parsed.permitsKey("RSA", 2047));
        assertTrue(parsed.permitsKey("RSA", 2048));
    }

    @Test
    public void disabledAlgorithmsRejectAWildcardOutsideASuiteName() {
        try {
            DisabledAlgorithms.parse("RSA_*");
            fail("a wildcard outside a cipher suite name is a configuration error");
        } catch (IllegalArgumentException e) {
            // expected, as in SunJSSE
        }
    }

    @Test
    public void disabledAlgorithmsMatchAWildcardAnywhereInASuiteName() {
        DisabledAlgorithms.Parsed parsed = DisabledAlgorithms.parse("TLS_*_CBC_*");
        assertTrue("the pattern matches in the middle of the name",
            parsed.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"));
        assertFalse(parsed.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
    }

    @Test
    public void disabledAlgorithmsMatchSuiteComponents() {
        // An entry names the parts a suite is built from — the key exchange, the encryption and
        // the MAC hash — and rules out every suite built from them, as SunJSSE does.
        DisabledAlgorithms.Parsed dhe = DisabledAlgorithms.parse("DHE");
        assertTrue(dhe.disablesSuite("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"));
        assertFalse("ECDHE is not DHE", dhe.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        DisabledAlgorithms.Parsed ecdhe = DisabledAlgorithms.parse("ECDHE");
        assertTrue(ecdhe.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        assertFalse(ecdhe.disablesSuite("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"));
        DisabledAlgorithms.Parsed ecdh = DisabledAlgorithms.parse("ECDH");
        assertFalse("ECDH does not reach ECDHE, as in SunJSSE",
            ecdh.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        DisabledAlgorithms.Parsed sha1 = DisabledAlgorithms.parse("SHA1");
        assertTrue(sha1.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"));
        assertFalse(sha1.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"));
        for (String entry : new String[] {"SHA-1", "HmacSHA1"}) {
            DisabledAlgorithms.Parsed alias = DisabledAlgorithms.parse(entry);
            assertTrue("the other spelling of the hash: " + entry,
                alias.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"));
        }
        DisabledAlgorithms.Parsed bulk = DisabledAlgorithms.parse("AES_128_CBC");
        assertTrue(bulk.disablesSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"));
        assertFalse(bulk.disablesSuite("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256"));
        DisabledAlgorithms.Parsed chacha = DisabledAlgorithms.parse("chacha20-poly1305");
        assertTrue(chacha.disablesSuite("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"));
    }

    @Test
    public void aesSuiteNamesDistinguishLegacyCiphersFromTls13() {
        for (String bits : new String[] {"128", "256"}) {
            String cipher = "AES_" + bits + "_GCM";
            String hash = "128".equals(bits) ? "_SHA256" : "_SHA384";
            String legacy = "TLS_ECDHE_RSA_WITH_" + cipher + hash;
            String modern = "TLS_" + cipher + hash;
            assertTrue(DisabledAlgorithms.parse(cipher).disablesSuite(legacy));
            assertFalse(DisabledAlgorithms.parse(cipher).disablesSuite(modern));
            for (String suite : new String[] {legacy, modern}) {
                assertFalse(DisabledAlgorithms.parse("AES_" + bits).disablesSuite(suite));
                for (String name : new String[] {"AES", "GCM", "NoPadding"}) {
                    assertTrue(name, DisabledAlgorithms.parse(name).disablesSuite(suite));
                }
            }
        }
    }

    @Test
    public void tls12ChecksBothRecordMacAndPrf() {
        String cbc = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA";
        assertTrue(DisabledAlgorithms.parse("HmacSHA1").disablesSuite(cbc));
        for (String name : new String[] {"SHA256", "SHA-256", "HmacSHA256"}) {
            DisabledAlgorithms.Parsed rules = DisabledAlgorithms.parse(name);
            assertTrue(name, rules.disablesSuite(cbc));
            assertTrue(name, rules.disablesSuite("TLS_ECDHE_ECDSA_WITH_AES_256_CCM"));
            assertFalse(name, rules.disablesSuite("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"));
        }
    }

    @Test
    public void keySizeConditionsReadEveryOperator() {
        assertEquals("RSA keySize < 2048", false, permitsKeySize("RSA keySize < 2048", 1024));
        assertEquals(true, permitsKeySize("RSA keySize < 2048", 2048));
        assertEquals(false, permitsKeySize("RSA keySize <= 2048", 2048));
        assertEquals(true, permitsKeySize("RSA keySize <= 2048", 2049));
        assertEquals(true, permitsKeySize("RSA keySize > 2048", 2048));
        assertEquals(false, permitsKeySize("RSA keySize >= 2048", 4096));
        assertEquals(false, permitsKeySize("RSA keySize == 2048", 2048));
        assertEquals(true, permitsKeySize("RSA keySize == 2048", 3072));
        assertEquals(false, permitsKeySize("RSA keySize != 2048", 3072));
        assertEquals(true, permitsKeySize("RSA keySize != 2048", 2048));
    }

    private static boolean permitsKeySize(String entry, int bits) {
        return DisabledAlgorithms.parse(entry).permitsKey("RSA", bits);
    }

    @Test
    public void keySizeConditionsAreConjoinedWithinAnEntry() {
        assertTrue(permitsKeySize("RSA keySize < 3072 & keySize > 4096", 2048));
        assertFalse(permitsKeySize("RSA keySize < 3072 & keySize > 1024", 2048));
        assertFalse(permitsKeySize("RSA keySize < 3072, RSA keySize > 4096", 2048));
        assertTrue(permitsKeySize("RSA keySize < 3072 & usage TLSClient", 2048));
        DisabledAlgorithms.Parsed conflicts = DisabledAlgorithms.parse("EC usage TLSServer & usage TLSClient");
        assertFalse(conflicts.disablesCertificate("EC"));
    }

    @Test
    public void denyAfterRestrictsCertificatesFromTheUtcDate() throws Exception {
        X509Certificate[] chain = TestPki.server(TestPki.RSA).chain;
        X509Certificate[] anchors = {TestPki.root().certificate};
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            String today = java.time.LocalDate.now(java.time.ZoneOffset.UTC).toString();
            for (String rule : new String[] {"RSA denyAfter " + today, "RSA keySize < 3072 & denyAfter 2000-01-01",
                    "SHA256 denyAfter 2000-01-01"}) {
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(rule));
                assertThrows(rule, CertificateException.class,
                    () -> DisabledAlgorithms.checkChain(chain, anchors, null));
            }
            for (String rule : new String[] {"RSA denyAfter 2099-01-01", "RSA denyAfter 2000-01-01 & keySize < 1024",
                    "RSA keySize < 3072 & denyAfter 2099-01-01"}) {
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(rule));
                DisabledAlgorithms.checkChain(chain, anchors, null);
            }
            assertThrows(IllegalArgumentException.class, () -> DisabledAlgorithms.parse("RSA denyAfter 2025-02-29"));
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void disabledCurvesApplyToLeafAndIntermediateKeys() throws Exception {
        X509Certificate[] anchors = {TestPki.root().certificate};
        X509Certificate[] rsa = TestPki.issue(TestPki.intermediate(TestPki.EC), "test", TestPki.RSA,
            null, null, true).chain;
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            for (X509Certificate[] chain : new X509Certificate[][] {TestPki.server(TestPki.EC).chain, rsa}) {
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("secp384r1"));
                DisabledAlgorithms.checkChain(chain, anchors, null);
                // As in SunJSSE, the curve lookup considers only unconditional names.
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("secp256r1 denyAfter 2000-01-01"));
                DisabledAlgorithms.checkChain(chain, anchors, null);
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("secp256r1"));
                assertThrows(CertificateException.class, () -> DisabledAlgorithms.checkChain(chain, anchors, null));
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void aKeySizeConditionDoesNotDisableTheAlgorithm() {
        // A condition on the key size is not a disable of the name: "RSA keySize == 2048" must not
        // turn into "no RSA at all", and the suites of an algorithm whose keys are large enough
        // stay enabled.
        DisabledAlgorithms.Parsed parsed = DisabledAlgorithms.parse("RSA keySize == 2048");
        assertTrue(parsed.names.isEmpty());
        assertFalse(parsed.disables("RSA"));
        assertFalse(parsed.disablesSuite("TLS_RSA_WITH_AES_128_GCM_SHA256"));
        assertFalse("a 2048-bit key fails the condition", parsed.permitsKey("RSA", 2048));
        assertTrue("a larger key passes the condition", parsed.permitsKey("RSA", 3072));
    }

    @Test
    public void unknownConditionsFailButCertPathConditionsAreInert() {
        assertThrows(IllegalArgumentException.class, () -> DisabledAlgorithms.parse("RSA keySize < 1024 & fooBar"));
        assertThrows(IllegalArgumentException.class, () -> DisabledAlgorithms.parse("foo bar"));
        DisabledAlgorithms.Parsed parsed = DisabledAlgorithms.parse(
            "SHA1 usage Unknown, RSA keySize < 3072 & jdkCA, TLSv1.2");
        assertEquals(new HashSet<>(Arrays.asList("TLSV1.2")), parsed.names);
        assertEquals(2, parsed.ignored.size());
        assertFalse(parsed.disables("SHA1"));
        assertFalse(parsed.disables("RSA"));
        assertTrue(parsed.permitsKey("RSA", 1024));
    }

    @Test
    public void certPathUsagesDoNotRestrictTlsNamesOrKeys() {
        DisabledAlgorithms.Parsed parsed = DisabledAlgorithms.parse(
            "SHA1 usage TLSServer, EC keySize < 4096 & usage TLSClient, RSA usage TLSServer & keySize < 3072");
        assertFalse(parsed.disablesCertificate("SHA1"));
        assertTrue(parsed.permitsKey("EC", 256));
        assertTrue(parsed.permitsKey("RSA", 2048));
    }

    @Test
    public void signatureScopeAppliesOnlyAsTheLeadingCondition() throws Exception {
        for (String condition : new String[] {"keySize < 1024", "denyAfter 2099-01-01"}) {
            String scope = "usage HandshakeSignature";
            DisabledAlgorithms.Parsed first = DisabledAlgorithms.parse("RSA " + scope + " & " + condition);
            String[] schemes = first.signatureSchemes(null).handshakeSchemes();
            assertNotNull(schemes);
            assertFalse(Arrays.asList(schemes).contains("rsa_pss_rsae_sha256"));
            assertTrue(Arrays.asList(first.signatureSchemes(null).certificateAlgorithms()).contains("SHA256withRSA"));
            DisabledAlgorithms.Parsed last = DisabledAlgorithms.parse("RSA " + condition + " & " + scope);
            assertNull(last.signatureSchemes(null).handshakeSchemes());
            DisabledAlgorithms.Parsed cert = DisabledAlgorithms.parse("RSA usage CertificateSignature & " + condition);
            assertFalse(Arrays.asList(cert.signatureSchemes(null).certificateAlgorithms()).contains("SHA256withRSA"));
        }
    }

    @Test
    public void signatureAndCertPathUsagesCannotShareOneCondition() {
        for (String values : new String[] {"TLSServer HandshakeSignature", "CertificateSignature TLSClient",
                "TLSServer & HandshakeSignature"}) {
            assertThrows(IllegalArgumentException.class, () -> DisabledAlgorithms.parse("RSA usage " + values));
        }
        DisabledAlgorithms.parse("RSA usage TLSServer & usage HandshakeSignature");
    }

    @Test
    public void namedGroupsAreFilteredAfterTheirNamesAreNormalized() throws Exception {
        // A group cannot slip past the property behind whitespace or another spelling: the
        // names are normalized first and only then checked.
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("x25519"));
            SSLEngine engine = clientContext(TestPki.client(TestPki.EC)).createSSLEngine("localhost", 1);
            engine.setUseClientMode(true);
            SSLParameters parameters = engine.getSSLParameters();
            PlatformApi.setNamedGroups(parameters, new String[] {" x25519 ", "X25519", "secp256r1"});
            engine.setSSLParameters(parameters);
            // The named-group API of SSLParameters came with Java 20; on an earlier runtime
            // setNamedGroups above was a no-op and there is no list to read back, so the
            // normalization-and-filter expectation is only asserted where the API exists.
            String[] groups = PlatformApi.getNamedGroups(engine.getSSLParameters());
            if (groups != null) {
                assertEquals(Collections.singletonList("secp256r1"), Arrays.asList(groups));
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void onlyNamedCurvesCanBeIncludedAndOnlyOnce() {
        String include = "include jdk.disabled.namedCurves";
        DisabledAlgorithms.Parsed parsed = DisabledAlgorithms.parse("INCLUDE JDK.DISABLED.NAMEDCURVES",
            "secp256r1, X9.62 prime192v2");
        assertTrue(parsed.disables("secp256r1"));
        assertTrue(parsed.disables("X9.62 prime192v2"));
        assertThrows(IllegalArgumentException.class, () -> DisabledAlgorithms.parse(include, include));
        assertThrows(IllegalArgumentException.class,
            () -> DisabledAlgorithms.parse("include jdk.certpath.disabledAlgorithms"));
        assertThrows(IllegalArgumentException.class, () -> DisabledAlgorithms.parse("include hitls.test.property"));
    }

    @Test
    public void jdkDisabledAlgorithmsFiltersNegotiation() throws Exception {
        // The parsed property is injected instead of the JVM-wide one being rewritten: a test
        // must not leave SunJSSE reading a value it cached from a moment inside the test.
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(
                "TLSv1.2, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, TLS_ECDHE_RSA_*, X25519, RSA keySize < 2048"));

            SSLContext clientCtx = clientContext(TestPki.client(TestPki.EC));
            SSLContext serverCtx = serverContext(TestPki.server(TestPki.EC));
            SSLEngine engine = clientCtx.createSSLEngine("localhost", 1);
            engine.setUseClientMode(true);
            // The disabled protocol leaves the enabled list.
            assertFalse(Arrays.asList(engine.getEnabledProtocols()).contains(TLS12));

            String[] configured = {"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"};
            assertFalse(Arrays.asList(engine.getEnabledCipherSuites()).contains(configured[2]));
            SSLParameters parameters = engine.getSSLParameters();
            parameters.setCipherSuites(configured);
            PlatformApi.setNamedGroups(parameters, new String[] {"x25519", "secp256r1"});
            engine.setSSLParameters(parameters);
            assertArrayEquals(configured, engine.getEnabledCipherSuites());
            assertThrows(IllegalArgumentException.class, () -> engine.setEnabledCipherSuites(
                new String[] {configured[2], "TLS_UNKNOWN"}));
            assertArrayEquals(configured, engine.getEnabledCipherSuites());

            // The named group API of SSLParameters came with Java 20; on an earlier runtime it is
            // absent (setNamedGroups above was a no-op too) and the group filtering is then
            // covered only by the handshake below.
            String[] groups = PlatformApi.getNamedGroups(engine.getSSLParameters());
            if (groups != null) {
                assertFalse("the disabled group is not enabled", Arrays.asList(groups).contains("x25519"));
                assertTrue("an enabled group is kept", Arrays.asList(groups).contains("secp256r1"));
            }

            // As in SunJSSE: a disabled cipher suite leaves the supported list too (exact and
            // pattern), while a disabled protocol or named group stays listed as something the
            // provider can do.
            List<String> supportedSuites = Arrays.asList(engine.getSupportedCipherSuites());
            assertFalse(supportedSuites.contains(configured[0]));
            assertTrue(supportedSuites.contains(configured[1]));
            assertFalse(supportedSuites.contains(configured[2]));
            assertTrue(Arrays.asList(engine.getSupportedProtocols()).contains(TLS12));
            String[] supportedGroups = PlatformApi.getNamedGroups(clientCtx.getSupportedSSLParameters());
            if (supportedGroups != null) {
                assertTrue("a disabled group stays supported", Arrays.asList(supportedGroups).contains("x25519"));
            }

            // What is left still negotiates: TLS 1.3 over another group.
            EnginePair pair = EnginePair.tls(clientCtx, serverCtx);
            pair.handshake();
            assertEquals(TLS13, pair.client.getSession().getProtocol());
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void disabledSuitesCanBeConfiguredButAreNeverNegotiated() throws Exception {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(
                "TLS_ECDHE_RSA_*, TLS_AES_256_GCM_SHA384, AES_256_GCM"));
            for (String protocol : new String[] {TLS12, TLS13}) {
                String prefix = protocol.equals(TLS12) ? "TLS_ECDHE_ECDSA_WITH_" : "TLS_";
                String[] suites = {prefix + "AES_256_GCM_SHA384", prefix + "AES_128_GCM_SHA256"};
                EnginePair pair = pair(protocol);
                pair.client.setEnabledCipherSuites(suites);
                pair.server.setSSLParameters(new SSLParameters(suites));
                assertArrayEquals(suites, pair.client.getSSLParameters().getCipherSuites());
                assertArrayEquals(suites, pair.server.getEnabledCipherSuites());
                pair.handshake();
                assertEquals(suites[1], pair.client.getSession().getCipherSuite());
            }
            EnginePair disabled = pair(null);
            for (SSLEngine engine : new SSLEngine[] {disabled.client, disabled.server}) {
                engine.setEnabledCipherSuites(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                    "TLS_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"});
                assertThrows(SSLHandshakeException.class, engine::beginHandshake);
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void constraintsFilterProtocolsOnEitherPeer() throws Exception {
        for (boolean client : new boolean[] {true, false}) {
            EnginePair pair = pair(null);
            SSLEngine engine = client ? pair.client : pair.server;
            String[] configured = engine.getEnabledProtocols();
            restrict(engine, new RejectAlgorithms(TLS13));
            pair.handshake();
            assertEquals(TLS12, pair.client.getSession().getProtocol());
            assertArrayEquals(configured, engine.getEnabledProtocols());
        }
    }

    @Test
    public void constraintsFilterDtlsProtocols() throws Exception {
        SSLContext client = TestPki.hitlsContext("DTLS", null, TestPki.trustRoot());
        SSLContext server = TestPki.hitlsContext("DTLS", TestPki.keyManagers(TestPki.server(TestPki.EC)),
            TestPki.trustRoot());
        EnginePair pair = EnginePair.dtls(client, server);
        restrict(pair.client, new RejectAlgorithms("DTLSv1.3"));
        pair.handshake();
        assertEquals("DTLSv1.2", pair.client.getSession().getProtocol());
    }

    @Test
    public void constraintsApplyWhenAnEarlierConnectionWasUnrestricted() throws Exception {
        for (String protocol : new String[] {TLS12, TLS13}) {
            SSLContext client = clientContext();
            SSLContext server = serverContext(TestPki.server(TestPki.EC));
            EnginePair first = EnginePair.tls(client, server);
            first.client.setEnabledProtocols(new String[] {protocol});
            first.handshake();
            assertRoundTrip(first, 10);
            first.close(first.client);

            EnginePair second = EnginePair.tls(client, server);
            second.client.setEnabledProtocols(new String[] {protocol});
            restrict(second.client, rejectServerKey());
            SSLException failure = second.handshakeExpectingFailure();
            assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
            assertFalse(second.client.getSession().isValid());
        }
    }

    @Test
    public void constraintsExcludeHandshakeSignatureSchemes() throws Exception {
        for (boolean client : new boolean[] {true, false}) {
            SSLContext clientContext = clientContext();
            SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
            EnginePair pair = EnginePair.tls(clientContext, serverContext);
            pair.client.setEnabledProtocols(new String[] {TLS13});
            restrict(client ? pair.client : pair.server, new RejectAlgorithms("ecdsa_secp256r1_sha256"));
            pair.handshakeExpectingFailure();
            EnginePair.tls(clientContext, serverContext).handshake();
        }
    }

    @Test
    public void constraintsCheckSignatureKeysAndCurvesOnEitherPeer() throws Exception {
        for (String denied : new String[] {"RSA", "EC", "secp256r1"}) {
            String keyType = "RSA".equals(denied) ? TestPki.RSA : TestPki.EC;
            for (boolean client : new boolean[] {true, false}) {
                EnginePair pair = EnginePair.tls(clientContext(), serverContext(TestPki.server(keyType)));
                pair.client.setEnabledProtocols(new String[] {TLS13});
                SSLEngine engine = client ? pair.client : pair.server;
                SSLParameters params = engine.getSSLParameters();
                // The signing curve must still be checked when key exchange uses X25519.
                PlatformApi.setNamedGroups(params, new String[] {"x25519"});
                params.setAlgorithmConstraints(new RejectAlgorithms(denied));
                engine.setSSLParameters(params);
                pair.handshakeExpectingFailure();
            }
        }
    }

    @Test
    public void signatureSchemesDistinguishKeyTypesAndCheckCurveParameters() throws Exception {
        AlgorithmConstraints reject = new RejectAlgorithms("RSA", "EdDSA") {
            @Override
            public boolean permits(Set<CryptoPrimitive> primitives, String name, AlgorithmParameters params) {
                if ("EC".equals(name) && primitives.contains(CryptoPrimitive.KEY_AGREEMENT) && params != null) {
                    try {
                        return params.getParameterSpec(ECParameterSpec.class).getOrder().bitLength() != 256;
                    } catch (InvalidParameterSpecException e) {
                        throw new AssertionError(e);
                    }
                }
                return super.permits(primitives, name, params);
            }
        };
        String[] allowed = DisabledAlgorithms.parse("").signatureSchemes(reject).handshakeSchemes();
        assertNotNull(allowed);
        List<String> schemes = Arrays.asList(allowed);
        assertFalse(schemes.contains("rsa_pss_rsae_sha256"));
        assertFalse(schemes.contains("rsa_pkcs1_sha256"));
        assertTrue(schemes.contains("rsa_pss_pss_sha256"));
        assertFalse(schemes.contains("ed25519"));
        assertFalse(schemes.contains("ecdsa_secp256r1_sha256"));
        assertTrue(schemes.contains("ecdsa_secp384r1_sha384"));
    }

    @Test
    public void signaturePropertyAppliesWithAndWithoutUserConstraints() throws Exception {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            for (String rule : new String[] {"RSASSA-PSS",
                    "rsa_pss_rsae_sha256, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512",
                    "RSA usage HandshakeSignature", "ecdsa_secp256r1_sha256 usage HandshakeSignature"}) {
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(rule));
                String keyType = rule.startsWith("ecdsa") ? TestPki.EC : TestPki.RSA;
                for (boolean user : new boolean[] {false, true}) {
                    EnginePair pair = EnginePair.tls(clientContext(), serverContext(TestPki.server(keyType)));
                    pair.client.setEnabledProtocols(new String[] {TLS13});
                    if (user) {
                        restrict(pair.client, new RejectAlgorithms());
                        restrict(pair.server, new RejectAlgorithms());
                    }
                    pair.handshakeExpectingFailure();
                }
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void signaturePropertyMatchesComponentsWithoutChangingCertificateRules() throws Exception {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            DisabledAlgorithms.Parsed rules = DisabledAlgorithms.parse(
                "SHA-1, SHA224withRSA, secp384r1, SHA256withECDSA usage HandshakeSignature, RSA keySize < 2048");
            assertTrue(rules.ignored.isEmpty());
            DisabledAlgorithms.parsedForTest(rules);
            String[] allowed = rules.signatureSchemes(null).handshakeSchemes();
            assertNotNull(allowed);
            List<String> schemes = Arrays.asList(allowed);
            assertFalse(schemes.contains("rsa_pkcs1_sha1"));
            assertFalse(schemes.contains("ecdsa_sha1"));
            assertFalse(schemes.contains("dsa_sha1"));
            assertFalse(schemes.contains("rsa_pkcs1_sha224"));
            assertFalse(schemes.contains("ecdsa_secp384r1_sha384"));
            assertFalse(schemes.contains("ecdsa_secp256r1_sha256"));
            assertTrue(schemes.contains("ecdsa_secp521r1_sha512"));
            assertTrue(schemes.contains("rsa_pss_rsae_sha256"));
            DisabledAlgorithms.checkChain(TestPki.server(TestPki.EC).chain,
                new X509Certificate[] {TestPki.root().certificate}, null);
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void certificateSignaturesRespectTheSchemeAndUsage() throws Exception {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            // An RSA server can sign the handshake even if its issuer's ECDSA signature is disabled.
            for (boolean extended : new boolean[] {false, true}) {
                TrustManager[] trust = extended ? TestPki.trustRoot() : TestPki.plainTrustManagers(TestPki.trustRoot());
                for (String rule : new String[] {"ecdsa_secp256r1_sha256", "secp256r1",
                        "ecdsa_secp256r1_sha256 usage CertificateSignature",
                        "ecdsa_secp256r1_sha256 usage HandshakeSignature"}) {
                    DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(rule));
                    SSLContext client = TestPki.hitlsContext("TLS", null, trust);
                    EnginePair pair = EnginePair.tls(client, serverContext(TestPki.server(TestPki.RSA)));
                    pair.client.setEnabledProtocols(new String[] {TLS13});
                    if (rule.endsWith("HandshakeSignature")) {
                        pair.handshake();
                        pair.close(pair.client);
                    } else {
                        SSLException error = pair.handshakeExpectingFailure();
                        assertTrue(rule + ": " + error, hasCause(error, CertificateException.class));
                    }
                }
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void signatureCurveSizesAndUsageScopesStaySeparate() throws Exception {
        DisabledAlgorithms.Parsed rules = DisabledAlgorithms.parse("EC keySize < 384, "
            + "rsa_pkcs1_sha256 usage CertificateSignature HandshakeSignature, "
            + "rsa_pkcs1_sha384 usage CertificateSignature, RSA usage TLSClient");
        String[] allowed = rules.signatureSchemes(null).handshakeSchemes();
        assertNotNull(allowed);
        List<String> schemes = Arrays.asList(allowed);
        assertFalse(schemes.contains("ecdsa_secp256r1_sha256"));
        assertTrue(schemes.contains("ecdsa_secp384r1_sha384"));
        assertFalse(schemes.contains("rsa_pkcs1_sha256"));
        assertTrue(schemes.contains("rsa_pkcs1_sha384"));
        List<String> certs = Arrays.asList(rules.signatureSchemes(null).certificateAlgorithms());
        assertFalse(certs.contains("SHA256withRSA"));
        assertFalse(certs.contains("SHA384withRSA"));
        assertTrue(certs.contains("SHA512withRSA"));
    }

    @Test
    public void constraintsReceivePssParametersAndAllowOtherSchemes() throws Exception {
        EnginePair pair = pair(TLS13);
        Set<String> hashes = new HashSet<>();
        restrict(pair.client, new RejectAlgorithms() {
            @Override
            public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, AlgorithmParameters params) {
                if (!"RSASSA-PSS".equals(algorithm) || params == null) {
                    return true;
                }
                try {
                    hashes.add(params.getParameterSpec(PSSParameterSpec.class).getDigestAlgorithm());
                } catch (InvalidParameterSpecException e) {
                    throw new AssertionError(e);
                }
                return false;
            }
        });
        pair.handshake();
        assertEquals(new HashSet<>(Arrays.asList("SHA-256", "SHA-384", "SHA-512")), hashes);
        assertRoundTrip(pair, 10);
    }

    @Test
    public void constraintsFilterSuitesOnEitherPeer() throws Exception {
        String[] suites = {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"};
        for (boolean client : new boolean[] {true, false}) {
            EnginePair pair = pair(TLS13);
            pair.client.setEnabledCipherSuites(suites);
            pair.server.setEnabledCipherSuites(suites);
            SSLEngine engine = client ? pair.client : pair.server;
            restrict(engine, new RejectAlgorithms(suites[0]));
            pair.handshake();
            assertEquals(suites[1], pair.client.getSession().getCipherSuite());
            assertArrayEquals(suites, engine.getEnabledCipherSuites());
            assertRoundTrip(pair, 10);
        }
    }

    @Test
    public void userConstraintsReceiveWholeSuitesOnly() throws Exception {
        for (String protocol : new String[] {TLS12, TLS13}) {
            String suite = protocol.equals(TLS13) ? "TLS_AES_128_GCM_SHA256"
                : "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
            EnginePair pair = pair(protocol);
            pair.client.setEnabledCipherSuites(new String[] {suite});
            for (SSLEngine engine : new SSLEngine[] {pair.client, pair.server}) {
                restrict(engine, new RejectAlgorithms("AES", "AES/GCM/NoPadding", "AES_128_GCM",
                    "SHA256", "HmacSHA256", "ECDHE"));
            }
            pair.handshake();
            assertEquals(suite, pair.client.getSession().getCipherSuite());
            pair.close(pair.client);
        }
    }

    @Test
    public void constraintsCanExcludeAllGroupsOrCiphers() throws Exception {
        for (String[] rejected : new String[][] {HiTlsNamedGroup.supportedNames(false),
                {"TLS_AES_128_GCM_SHA256"}}) {
            SSLEngine engine = pair(TLS13).client;
            engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
            restrict(engine, new RejectAlgorithms(rejected));
            try {
                engine.beginHandshake();
                fail("No allowed negotiation with " + Arrays.toString(rejected));
            } catch (SSLHandshakeException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("AlgorithmConstraints"));
                assertEquals(0, nativeConnection(engine));
            }
        }
    }

    @Test
    public void groupConstraintsCheckTheKeyAgreementAndCurveParameters() throws Exception {
        // Keep the certificate path independent of the P-256 key exchange restriction.
        TrustManager[] trust = TestPki.trustManagers(TestPki.intermediate(TestPki.RSA).certificate);
        EnginePair pair = EnginePair.tls(TestPki.hitlsContext("TLS", null, trust),
            serverContext(TestPki.server(TestPki.RSA)));
        pair.client.setEnabledProtocols(new String[] {TLS13});
        restrict(pair.client, new RejectAlgorithms("XDH", "X25519MLKEM768") {
            @Override
            public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, AlgorithmParameters params) {
                if ("EC".equals(algorithm) && params != null) {
                    try {
                        return params.getParameterSpec(ECParameterSpec.class).getCurve().getField().getFieldSize() > 256;
                    } catch (InvalidParameterSpecException e) {
                        throw new AssertionError(e);
                    }
                }
                return super.permits(primitives, algorithm, params);
            }
        });
        HelloTrace trace = HelloTrace.attach(pair);
        pair.handshake();
        List<String> offered = trace.read().clientHellos.get(0).supportedGroups;
        assertFalse(offered.toString(), offered.contains("x25519"));
        assertFalse(offered.toString(), offered.contains("secp256r1"));
        assertTrue(offered.toString(), offered.contains("secp384r1"));
    }

    @Test
    public void constraintsCheckCertificateSignatureWithIssuerKey() throws Exception {
        SSLContext client = TestPki.hitlsContext("TLS", null, TestPki.plainTrustManagers(TestPki.trustRoot()));
        EnginePair pair = EnginePair.tls(client, serverContext(TestPki.server(TestPki.EC)));
        restrict(pair.client, new RejectAlgorithms() {
            @Override
            public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, Key key,
                    AlgorithmParameters parameters) {
                return !TestPki.root().certificate.getPublicKey().equals(key);
            }
        });
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
    }

    @Test
    public void constraintsCheckLocalCertificateKey() throws Exception {
        EnginePair pair = pair(TLS13);
        restrict(pair.server, rejectServerKey());
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
    }

    private static AlgorithmConstraints rejectServerKey() {
        return rejectKey(TestPki.server(TestPki.EC).leaf().getPublicKey());
    }

    private static AlgorithmConstraints rejectKey(Key rejected) {
        return new RejectAlgorithms() {
            @Override
            public boolean permits(Set<CryptoPrimitive> primitives, Key key) {
                return !rejected.equals(key);
            }
        };
    }

    private static void restrict(SSLEngine engine, AlgorithmConstraints constraints) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setAlgorithmConstraints(constraints);
        engine.setSSLParameters(parameters);
    }

    static class RejectAlgorithms implements AlgorithmConstraints {
        private final List<String> rejected;

        RejectAlgorithms(String... rejected) {
            this.rejected = Arrays.asList(rejected);
        }

        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, AlgorithmParameters parameters) {
            return !rejected.contains(algorithm);
        }

        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, Key key) {
            return true;
        }

        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, Key key,
                AlgorithmParameters parameters) {
            return true;
        }
    }

    @Test
    public void algorithmConstraintsRestrictTheServerCertificate() throws Exception {
        SSLContext clientContext = TestPki.hitlsContext("TLS", null,
            TestPki.plainTrustManagers(TestPki.trustRoot()));
        EnginePair pair = EnginePair.tls(clientContext, serverContext(TestPki.server(TestPki.EC)));
        SSLParameters parameters = pair.client.getSSLParameters();
        parameters.setAlgorithmConstraints(rejectServerKey());
        pair.client.setSSLParameters(parameters);
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
    }

    @Test
    public void keyConstraintsUseTheKeyUsagePrimitivesOfTheCertificate() throws Exception {
        // The key of a certificate is checked with the primitives its key usage extension
        // declares, as SunJSSE's AlgorithmChecker does. The certificates of the server chain
        // carry digitalSignature and keyCertSign only, so a constraint that rejects
        // KEY_AGREEMENT alone does not reach their keys and the handshake goes through, while
        // one that rejects SIGNATURE does not.
        for (final CryptoPrimitive rejected : new CryptoPrimitive[] {CryptoPrimitive.SIGNATURE,
                CryptoPrimitive.KEY_AGREEMENT}) {
            AlgorithmConstraints constraint = new AlgorithmConstraints() {
                @Override
                public boolean permits(Set<CryptoPrimitive> primitives, String algorithm,
                        AlgorithmParameters parameters) {
                    return true;
                }

                @Override
                public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, Key key,
                        AlgorithmParameters parameters) {
                    return true;
                }

                @Override
                public boolean permits(Set<CryptoPrimitive> primitives, Key key) {
                    return !primitives.contains(rejected);
                }
            };
            SSLContext clientContext = TestPki.hitlsContext("TLS", null,
                TestPki.plainTrustManagers(TestPki.trustRoot()));
            EnginePair pair = EnginePair.tls(clientContext, serverContext(TestPki.server(TestPki.EC)));
            SSLParameters parameters = pair.client.getSSLParameters();
            parameters.setAlgorithmConstraints(constraint);
            pair.client.setSSLParameters(parameters);
            if (rejected == CryptoPrimitive.SIGNATURE) {
                SSLException failure = pair.handshakeExpectingFailure();
                assertTrue(rejected + ": " + failure, hasCause(failure, CertificateException.class));
            } else {
                pair.handshake();
                assertRoundTrip(pair, 10);
            }
        }
    }

    @Test
    public void constraintChecksRunAfterTheTrustManagerAccepts() throws Exception {
        // The stack wraps a plain trust manager: the manager accepts the chain first, and only
        // then the constraint is applied. The counter proves that order, and the pass without a
        // constraint proves the rejection came from the constraint, not a broken configuration.
        TestPki.CountingPlainTrustManager trust =
            new TestPki.CountingPlainTrustManager(TestPki.trustRoot());
        SSLContext clientContext = TestPki.hitlsContext("TLS", null, trust.asArray());
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));

        EnginePair pair = EnginePair.tls(clientContext, serverContext);
        SSLParameters parameters = pair.client.getSSLParameters();
        parameters.setAlgorithmConstraints(rejectServerKey());
        pair.client.setSSLParameters(parameters);
        SSLException failure = pair.handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
        assertEquals("the trust manager accepted the chain before the constraint rejected it", 1,
            trust.serverChecks.get());

        // Without a constraint the handshake goes through, and the manager saw the chain again.
        pair = EnginePair.tls(clientContext, serverContext);
        pair.handshake();
        assertEquals(2, trust.serverChecks.get());
    }

    @Test
    public void keySizesOfThePropertyHoldForAPlainTrustManager() throws Exception {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            SSLContext clientContext = TestPki.hitlsContext("TLS", null,
                TestPki.plainTrustManagers(TestPki.trustRoot()));
            // RSA signs the handshake. The P-256 intermediate still has to pass the size check.
            SSLContext serverContext = serverContext(TestPki.issue(TestPki.intermediate(TestPki.EC),
                "localhost", TestPki.RSA, null, null, true));
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("EC keySize < 4096"));
            EnginePair pair = EnginePair.tls(clientContext, serverContext);
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(failure.toString(), hasCause(failure, CertificateException.class));

            // A failed handshake caches nothing, so the pass below starts from a full handshake.
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("EC keySize < 224"));
            pair = EnginePair.tls(clientContext, serverContext);
            pair.handshake();
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void signatureAlgorithmsOfThePropertyHoldForAPlainTrustManager() throws Exception {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            SSLContext clientContext = TestPki.hitlsContext("TLS", null,
                TestPki.plainTrustManagers(TestPki.trustRoot()));
            SSLContext serverContext = serverContext(TestPki.issue(TestPki.intermediate(TestPki.EC),
                "localhost", TestPki.RSA, null, null, true));
            // The chain is signed with SHA256withECDSA: an entry that names the whole algorithm
            // rules it out, and so does one that names the hash or the key algorithm alone.
            for (String entry : new String[] {"SHA256withECDSA", "SHA256", "ECDSA"}) {
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(entry));
                EnginePair pair = EnginePair.tls(clientContext, serverContext);
                SSLException failure = pair.handshakeExpectingFailure();
                assertTrue(entry + ": " + failure, hasCause(failure, CertificateException.class));
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void dsaKeySizeIsUnknownWithoutParameters() throws Exception {
        TestPki.Authority issuer = TestPki.root();
        KeyFactory factory = KeyFactory.getInstance("DSA", "SUN");
        DSAPublicKey key = (DSAPublicKey) KeyPairGenerator.getInstance("DSA", factory.getProvider())
            .generateKeyPair().getPublic();
        PublicKey keyWithoutParams = factory.generatePublic(new DSAPublicKeySpec(key.getY(), null, null, null));
        long start = issuer.certificate.getNotBefore().getTime();
        long end = issuer.certificate.getNotAfter().getTime();
        X509Certificate leaf = TestPki.issueCertificate("dsa", key, issuer.name,
            issuer.keyPair.getPrivate(), false, null, null, start, end);
        X509Certificate leafWithoutParams = TestPki.issueCertificate("dsa", keyWithoutParams, issuer.name,
            issuer.keyPair.getPrivate(), false, null, null, start, end);
        assertNull(((DSAPublicKey) leafWithoutParams.getPublicKey()).getParams());

        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            int bits = key.getParams().getP().bitLength();
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("DSA keySize <= " + bits));
            DisabledAlgorithms.checkChain(new X509Certificate[] {leafWithoutParams}, null, null);
            assertThrows(CertificateException.class,
                () -> DisabledAlgorithms.checkChain(new X509Certificate[] {leaf}, null, null));
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("DSA"));
            assertThrows(CertificateException.class,
                () -> DisabledAlgorithms.checkChain(new X509Certificate[] {leafWithoutParams}, null, null));
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void propertyChecksSkipTheChainEndTheTrustManagerVouchesFor() throws Exception {
        // A chain of an RSA leaf below the EC root: the property's "EC" hits the root only. With
        // the root among the accepted issuers it is the trust manager's word, not the peer's,
        // and is not checked; without it, every certificate of the chain is, as in SunJSSE.
        TestPki.Identity identity = TestPki.issue(TestPki.root(), "anchor-skip", TestPki.RSA, null, null, true);
        X509Certificate[] chain = {identity.leaf(), TestPki.root().certificate};
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("EC"));
            DisabledAlgorithms.checkChain(chain, new X509Certificate[] {TestPki.root().certificate},
                null);
            try {
                DisabledAlgorithms.checkChain(chain, new X509Certificate[0], null);
                fail("the chain end was checked although nothing vouches for it");
            } catch (CertificateException e) {
                // expected
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void propertyChecksTheSignatureAndTheKeyOfEveryCheckedCertificate() throws Exception {
        // The leaf is signed with SHA256withECDSA over an RSA key: an entry may name the whole
        // signature algorithm, the hash — in either spelling — or the key algorithm of the
        // signature or of the key itself. The root is among the anchors, so the leaf is what
        // every entry below has to hit.
        TestPki.Identity identity = TestPki.issue(TestPki.root(), "anchor-skip", TestPki.RSA, null, null, true);
        X509Certificate[] chain = {identity.leaf(), TestPki.root().certificate};
        X509Certificate[] anchors = {TestPki.root().certificate};
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            for (String entry : new String[] {"SHA256withECDSA", "SHA256", "SHA-256", "ECDSA", "RSA"}) {
                DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(entry));
                try {
                    DisabledAlgorithms.checkChain(chain, anchors, null);
                    fail("the chain was not restricted by the entry: " + entry);
                } catch (CertificateException e) {
                    // expected
                }
            }
            // A different signature algorithm leaves the chain alone.
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("SHA256withRSA"));
            DisabledAlgorithms.checkChain(chain, anchors, null);
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    // ---- closing, half-close and record limits ------------------------------------------------

    /** The native handle of an engine's connection: 0 once the connection has been released. */
    private static long nativeConnection(SSLEngine engine) throws Exception {
        java.lang.reflect.Field field = HiTlsEngine.class.getDeclaredField("conn");
        field.setAccessible(true);
        return field.getLong(engine);
    }

    @Test
    public void errorBeforeConnectionSetupClosesEngine() throws Exception {
        SSLEngine engine = clientContext().createSSLEngine();
        engine.setUseClientMode(true);
        AssertionError failure = new AssertionError("setup failed");
        restrict(engine, new RejectAlgorithms() {
            @Override
            public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, AlgorithmParameters parameters) {
                throw failure;
            }
        });
        assertSame(failure, assertThrows(AssertionError.class, engine::beginHandshake));
        assertEquals(0, nativeConnection(engine));
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, engine.getHandshakeStatus());
        assertTrue(engine.isInboundDone() && engine.isOutboundDone());
    }

    @Test
    public void invalidationFailurePreservesRecordErrorAndReleasesConnection() throws Exception {
        EnginePair pair = pair(TLS12);
        pair.handshake();
        // Make session removal fail without touching the shared native allocator.
        Object context = pair.server.getSession().getSessionContext();
        java.lang.reflect.Field sessions = HiTlsSessionContext.class.getDeclaredField("sessionsById");
        sessions.setAccessible(true);
        Object original = sessions.get(context);
        sessions.set(context, Collections.unmodifiableMap(Collections.emptyMap()));
        try {
            pair.server.unwrap(ByteBuffer.allocate(5), ByteBuffer.allocate(1024));
            fail("Expected an invalid record");
        } catch (SSLException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("Unrecognized TLS record"));
            assertEquals(1, e.getSuppressed().length);
            assertTrue(e.getSuppressed()[0] instanceof UnsupportedOperationException);
            assertEquals(0, nativeConnection(pair.server));
        } finally {
            sessions.set(context, original);
        }
    }

    @Test
    public void closedEnginesReleaseTheirNativeConnection() throws Exception {
        // An orderly shutdown releases both engines' connections as they close.
        EnginePair pair = pair(null);
        pair.handshake();
        pair.close(pair.client);
        assertEquals("the initiator's connection must be released", 0, nativeConnection(pair.client));
        assertEquals("the peer's connection must be released", 0, nativeConnection(pair.server));

        // Closing without calling wrap() afterwards must not hold the connection until the
        // garbage collector gets to it: what is still queued moves to Java memory, and wrap()
        // serves it from there.
        pair = pair(null);
        pair.handshake();
        pair.client.closeOutbound(); // queues our close_notify
        try {
            pair.client.closeInbound(); // both directions are closed, the queue is not empty
            fail("the peer's close_notify has not arrived");
        } catch (SSLException e) {
            // expected: this engine is closing before the peer's close_notify
        }
        assertEquals("a closed engine must not wait for the garbage collector", 0,
            nativeConnection(pair.client));
        assertFalse("the close_notify is still to be sent", pair.client.isOutboundDone());
        assertEquals(HandshakeStatus.NEED_WRAP, pair.client.getHandshakeStatus());
        assertRecordDoesNotFit(pair.client, ByteBuffer.allocate(7));
        SSLEngineResult result = pair.wrap(pair.client, ByteBuffer.allocate(0));
        assertTrue("the close_notify must still come out of wrap", result.bytesProduced() > 0);
        assertEquals(Status.CLOSED, result.getStatus());
        assertTrue(pair.client.isOutboundDone());
        pair.deliver(pair.server);
        assertTrue(pair.server.isInboundDone());

        // A connection that failed during the handshake releases its connection as well; the
        // fatal alert moves to Java memory and still reaches the peer.
        SSLContext untrusting = TestPki.hitlsContext("TLS", null,
            TestPki.trustManagers(TestPki.otherRoot().certificate));
        EnginePair failing = EnginePair.tls(untrusting, serverContext(TestPki.server(TestPki.EC)));
        SSLException failure = failing.handshakeExpectingFailure();
        assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
        assertEquals("a failed engine must not wait for the garbage collector", 0,
            nativeConnection(failing.client));
        SSLException atServer = failing.deliverAlert(failing.client);
        assertTrue("the alert must still reach the peer",
            atServer.getMessage().contains("unknown_ca"));
    }

    @Test
    public void halfClosedConnectionStillReceives() throws Exception {
        // Our side closes first; the peer's data that was already on its way, and its
        // close_notify answer, still arrive afterwards.
        EnginePair pair = pair(null);
        pair.handshake();
        pair.client.closeOutbound();
        pair.flush(pair.client); // our close_notify, waiting in the pipe to the server
        byte[] data = random(1000, 1);
        pair.wrap(pair.server, ByteBuffer.wrap(data)); // the server writes before it sees it
        pair.deliver(pair.client); // its data still arrives on our open inbound side
        assertArrayEquals(data, pair.clientReceived.toByteArray());
        pair.deliver(pair.server); // now the server sees the close_notify and answers from the
        pair.flush(pair.server);  // tail of a connection that was released right away
        pair.deliver(pair.client);
        assertTrue(pair.client.isInboundDone());
        assertEquals(0, nativeConnection(pair.client));
        assertEquals(0, nativeConnection(pair.server));
    }

    @Test
    public void closeInboundWithoutThePeersCloseNotifyIsReported() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();
        pair.client.closeOutbound();
        pair.flush(pair.client);
        pair.deliver(pair.server); // the server answers with its own close_notify
        // The server's close_notify is left undelivered; closing the inbound side now is a
        // truncation, which the engine must report instead of treating it as an orderly end.
        try {
            pair.client.closeInbound();
            fail("closing inbound before the peer's close_notify");
        } catch (SSLException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("close_notify"));
        }
        assertTrue(pair.client.isInboundDone());
        // Both engines are fully closed, so both connections are released even though the
        // server's answer has not been picked up.
        assertEquals(0, nativeConnection(pair.client));
        assertEquals(0, nativeConnection(pair.server));
    }

    @Test
    public void oversizedRecordIsRejectedInsteadOfStalling() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();
        // A record body may claim at most 2^14 + 2048 bytes (RFC 5246 6.2.3). The largest
        // legal claim only waits for the rest of the record...
        ByteBuffer largest = ByteBuffer.allocate(5);
        largest.put((byte) 23).put((byte) 3).put((byte) 3).putShort((short) (16384 + 2048));
        largest.flip();
        SSLEngineResult result = pair.server.unwrap(largest, ByteBuffer.allocate(1024));
        assertEquals(Status.BUFFER_UNDERFLOW, result.getStatus());
        // ... while one byte more is refused at once instead of stalling the caller in
        // BUFFER_UNDERFLOW with a buffer that can never hold the record.
        ByteBuffer oversized = ByteBuffer.allocate(5 + 16384 + 2049);
        oversized.put((byte) 23).put((byte) 3).put((byte) 3).putShort((short) (16384 + 2049));
        oversized.put(new byte[16384 + 2049]);
        oversized.flip();
        try {
            pair.server.unwrap(oversized, ByteBuffer.allocate(1024));
            fail("a record this long must be refused");
        } catch (SSLException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("too long"));
        }
    }

    @Test
    public void recordAtThePacketBufferLimitIsNotStalled() throws Exception {
        // A record body may claim anything up to 2^14 + 2048 bytes, and an application that
        // sizes its network buffer from getPacketBufferSize() can hold one. unwrap() must
        // take the record in — here it is a fake one, so the stack reports a decryption
        // error — instead of stalling on BUFFER_UNDERFLOW with a buffer that cannot grow.
        EnginePair pair = pair(TLS13);
        pair.handshake();
        int body = 18000;
        ByteBuffer net = ByteBuffer.allocate(pair.server.getSession().getPacketBufferSize());
        net.put((byte) 23).put((byte) 3).put((byte) 3).putShort((short) body);
        net.put(new byte[body]);
        net.flip();
        ByteBuffer app = ByteBuffer.allocate(pair.server.getSession().getApplicationBufferSize());
        try {
            SSLEngineResult result = pair.server.unwrap(net, app);
            assertTrue("a record within the documented limit must not stall on BUFFER_UNDERFLOW",
                result.getStatus() != Status.BUFFER_UNDERFLOW);
        } catch (SSLException e) {
            // expected: the fake record fails to decrypt, which is the point of reading it
        }
    }

    @Test
    public void cbcWrapReservesExactlyTheUpperBound() throws Exception {
        String suite = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256";
        EnginePair pair = pair(TLS12);
        pair.client.setEnabledCipherSuites(new String[] {suite});
        pair.server.setEnabledCipherSuites(new String[] {suite});
        pair.handshake();
        // 96 bytes of plaintext with AES-128-CBC and SHA-256 take at most
        // 5 (header) + 96 + 16 (explicit IV) + 32 (MAC) + 16 (padding at its worst) = 165 bytes.
        // That much room is exactly what wrap() demands: one byte less is BUFFER_OVERFLOW.
        // 96 + 32 bytes are already a whole number of blocks, so the padding is 16 bytes and
        // the record really does reach the bound.
        byte[] message = random(96, 1);
        SSLEngineResult result = pair.client.wrap(ByteBuffer.wrap(message), ByteBuffer.allocate(164));
        assertEquals(Status.BUFFER_OVERFLOW, result.getStatus());
        assertEquals(0, result.bytesConsumed());
        ByteBuffer net = ByteBuffer.allocate(165);
        result = pair.client.wrap(ByteBuffer.wrap(message), net);
        assertEquals(Status.OK, result.getStatus());
        assertEquals(96, result.bytesConsumed());
        assertEquals("the record must reach the bound exactly", 165, result.bytesProduced());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, result.getHandshakeStatus());
        net.flip();
        // The receiver-side bound of a 165-byte CBC record: 165 - 5 (header) - 49 (explicit
        // IV, MAC, one byte of padding at the least) = 111 bytes of plaintext it may carry.
        ByteBuffer app = ByteBuffer.allocate(111);
        result = pair.server.unwrap(net, app);
        assertEquals(Status.OK, result.getStatus());
        assertEquals(165, result.bytesConsumed());
        assertEquals(96, result.bytesProduced());
        app.flip();
        byte[] received = new byte[96];
        app.get(received);
        assertArrayEquals(message, received);
    }
}
