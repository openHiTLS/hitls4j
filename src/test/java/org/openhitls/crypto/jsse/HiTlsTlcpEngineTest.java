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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.AlgorithmConstraints;
import java.security.AlgorithmParameters;
import java.security.CryptoPrimitive;
import java.security.Key;
import java.security.KeyPair;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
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
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;

import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.ExternalResource;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.core.TlsNative;

/** TLCP and DTLCP through {@link SSLEngine}, both ends on openHiTLS. */
public class HiTlsTlcpEngineTest extends BaseTest {
    @ClassRule
    public static final ExternalResource PROVIDER = TlcpPki.providerFirst();

    private static final String[] FAMILIES = {"TLCP", "DTLCP"};
    private static final String ECC_GCM = "TLS_ECC_SM4_GCM_SM3";
    private static final String ECC_CBC = "TLS_ECC_SM4_CBC_SM3";
    private static final String ECDHE_GCM = "TLS_ECDHE_SM4_GCM_SM3";
    private static final String ECDHE_CBC = "TLS_ECDHE_SM4_CBC_SM3";

    private static EnginePair pair(SSLContext client, SSLContext server) {
        return client.getProtocol().startsWith("D") ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
    }

    private static EnginePair pair(String family) {
        return pair(TlcpPki.context(family), TlcpPki.context(family, TlcpPki.server().both()));
    }

    /** Both sides have their certificates and offer only the given suite. */
    private static EnginePair mutual(String family, String suite) {
        EnginePair pair = pair(TlcpPki.context(family, TlcpPki.client().both()),
            TlcpPki.context(family, TlcpPki.server().both()));
        setSuites(pair, suite);
        return pair;
    }

    private static void setSuites(EnginePair pair, String... suites) {
        pair.client.setEnabledCipherSuites(suites);
        pair.server.setEnabledCipherSuites(suites);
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

    private static boolean hasCause(Throwable error, Class<? extends Throwable> type) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (type.isInstance(t)) {
                return true;
            }
        }
        return false;
    }

    private static void assertNoPeer(SSLSession session) {
        assertThrows(SSLPeerUnverifiedException.class, session::getPeerCertificates);
    }

    /** What a peer's session reports if the connection did not use the encryption certificate. */
    private static X509Certificate[] signingOnly(TlcpPki.Pair pair) {
        return pair.signing.chain;
    }

    // ---- handshake ---------------------------------------------------------------------------

    @Test
    public void handshake() throws Exception {
        for (String family : FAMILIES) {
            EnginePair pair = pair(family);
            assertEquals("NONE", pair.client.getSession().getProtocol());
            pair.handshake();

            SSLSession client = pair.client.getSession();
            SSLSession server = pair.server.getSession();
            assertEquals(family + "v1.1", client.getProtocol());
            assertEquals(family + "v1.1", server.getProtocol());
            assertEquals(ECC_GCM, client.getCipherSuite());
            assertEquals(ECC_GCM, server.getCipherSuite());
            assertTrue(client.isValid() && server.isValid());
            assertTrue(client.getId().length > 0);
            assertArrayEquals(client.getId(), server.getId());
            assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.client.getHandshakeStatus());

            X509Certificate[] expected = TlcpPki.server().certificates();
            assertArrayEquals(expected, client.getPeerCertificates());
            assertArrayEquals(expected, server.getLocalCertificates());
            assertEquals(expected[0].getSubjectX500Principal(), client.getPeerPrincipal());
            assertNull(client.getLocalCertificates());
            assertNoPeer(server);

            assertRoundTrip(pair, 1);
            assertRoundTrip(pair, 1000);
            pair.close(pair.client);
            assertTrue(pair.client.isInboundDone() && pair.client.isOutboundDone());
            assertTrue(pair.server.isInboundDone() && pair.server.isOutboundDone());
        }
    }

    @Test
    public void everySupportedCipherSuite() throws Exception {
        for (String family : FAMILIES) {
            String[] suites = TlcpPki.context(family).getSupportedSSLParameters().getCipherSuites();
            assertArrayEquals(new String[] {ECC_GCM, ECC_CBC, ECDHE_GCM, ECDHE_CBC}, suites);
            for (String suite : suites) {
                EnginePair pair = mutual(family, suite);
                pair.handshake();
                assertEquals(suite, pair.client.getSession().getCipherSuite());
                assertEquals(suite, pair.server.getSession().getCipherSuite());
                for (int length : new int[] {1, 15, 16, 17, 47, 48, 1000, 5000, 16383, 16384, 16385, 40000}) {
                    assertRoundTrip(pair, length);
                }
                pair.close(pair.server);
            }
        }
    }

    /** The engine sizes its buffers by the overhead it assumes for a suite. */
    @Test
    public void recordOverhead() throws Exception {
        for (String family : FAMILIES) {
            int header = family.equals("TLCP") ? 5 : 13;
            for (String name : new String[] {ECC_GCM, ECC_CBC, ECDHE_GCM, ECDHE_CBC}) {
                HiTlsCipherSuite suite = HiTlsCipherSuite.forName(name);
                assertSame(suite, HiTlsCipherSuite.forId(suite.id));
                assertEquals(name, TlsNative.cipherSuiteName(suite.id));
                assertFalse(name, suite.tls13);
                EnginePair pair = mutual(family, name);
                pair.handshake();
                int smallest = Integer.MAX_VALUE;
                int largest = 0;
                for (int length = 1; length <= 48; length++) {
                    // A buffer with just enough room for the most a record can take.
                    ByteBuffer net = ByteBuffer.allocate(header + suite.maxOverhead + length);
                    SSLEngineResult result = pair.client.wrap(ByteBuffer.allocate(length), net);
                    assertEquals(name, Status.OK, result.getStatus());
                    int overhead = result.bytesProduced() - header - length;
                    smallest = Math.min(smallest, overhead);
                    largest = Math.max(largest, overhead);
                    net.flip();
                    // The receiver must not ask for more room than the plaintext can take.
                    ByteBuffer app = ByteBuffer.allocate(net.remaining() - header - suite.minOverhead);
                    assertEquals(name, length, pair.server.unwrap(net, app).bytesProduced());
                }
                assertEquals(name, suite.minOverhead, smallest);
                assertEquals(name, suite.maxOverhead, largest);
            }
        }
    }

    @Test
    public void cipherSuitePreference() throws Exception {
        for (String family : FAMILIES) {
            for (boolean serverDecides : new boolean[] {true, false}) {
                EnginePair pair = pair(family);
                pair.client.setEnabledCipherSuites(new String[] {ECC_CBC, ECC_GCM});
                pair.server.setEnabledCipherSuites(new String[] {ECC_GCM, ECC_CBC});
                SSLParameters parameters = pair.server.getSSLParameters();
                parameters.setUseCipherSuitesOrder(serverDecides);
                pair.server.setSSLParameters(parameters);
                pair.handshake();
                assertEquals(serverDecides ? ECC_GCM : ECC_CBC, pair.server.getSession().getCipherSuite());
            }
            EnginePair disjoint = pair(family);
            disjoint.client.setEnabledCipherSuites(new String[] {ECC_CBC});
            disjoint.server.setEnabledCipherSuites(new String[] {ECC_GCM});
            assertTrue(disjoint.handshakeExpectingFailure() instanceof SSLHandshakeException);
            SSLException atClient = disjoint.deliverAlert(disjoint.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("handshake_failure"));
        }
    }

    /** Neither family talks to the other one; the peer learns why. */
    @Test
    public void otherFamiliesAreTurnedDown() throws Exception {
        TestPki.Identity rsa = TestPki.server(TestPki.RSA);
        SSLContext tls = TestPki.hitlsContext("TLS", TestPki.keyManagers(rsa), TestPki.trustRoot());
        SSLContext dtls = TestPki.hitlsContext("DTLS", TestPki.keyManagers(rsa), TestPki.trustRoot());
        SSLContext tlcp = TlcpPki.context("TLCP", TlcpPki.server().both());
        SSLContext dtlcp = TlcpPki.context("DTLCP", TlcpPki.server().both());

        EnginePair tlsClient = EnginePair.tls(tls, tlcp);
        tlsClient.handshakeExpectingFailure();
        SSLException atTlsClient = tlsClient.deliverAlert(tlsClient.server);
        assertTrue(atTlsClient.getMessage(), atTlsClient.getMessage().contains("received alert"));

        // A TLS server takes the record of a TLCP client for something else, as before.
        SSLException atTlsServer = EnginePair.tls(tlcp, tls).handshakeExpectingFailure();
        assertTrue(atTlsServer.getMessage(), atTlsServer.getMessage().contains("Unrecognized TLS record"));

        assertNotNull(EnginePair.dtls(dtls, dtlcp).handshakeExpectingFailure());
        assertNotNull(EnginePair.dtls(dtlcp, dtls).handshakeExpectingFailure());
    }

    @Test
    public void plaintextIsRecognized() {
        SSLEngine engine = TlcpPki.context("TLCP", TlcpPki.server().both()).createSSLEngine();
        engine.setUseClientMode(false);
        ByteBuffer http = ByteBuffer.wrap("GET / HTTP/1.1\r\n\r\n".getBytes());
        SSLException failure = assertThrows(SSLException.class,
            () -> engine.unwrap(http, ByteBuffer.allocate(1 << 15)));
        assertTrue(failure.getMessage(), failure.getMessage().contains("Unrecognized TLCP record"));
    }

    // ---- client authentication ---------------------------------------------------------------

    /**
     * The ECC suites use the encryption certificate of the server only. A client's one is not
     * checked then, so the server does not report it.
     */
    @Test
    public void clientAuthentication() throws Exception {
        for (String family : FAMILIES) {
            for (String suite : new String[] {ECC_GCM, ECC_CBC, ECDHE_GCM, ECDHE_CBC}) {
                for (boolean need : new boolean[] {true, false}) {
                    String label = family + " " + suite + (need ? " need" : " want");
                    EnginePair pair = mutual(family, suite);
                    if (need) {
                        pair.server.setNeedClientAuth(true);
                    } else {
                        pair.server.setWantClientAuth(true);
                    }
                    pair.handshake();
                    X509Certificate[] all = TlcpPki.client().certificates();
                    assertArrayEquals(label, all, pair.client.getSession().getLocalCertificates());
                    assertArrayEquals(label, suite.contains("ECDHE") ? all : signingOnly(TlcpPki.client()),
                        pair.server.getSession().getPeerCertificates());
                    assertArrayEquals(label, TlcpPki.server().certificates(),
                        pair.client.getSession().getPeerCertificates());
                    assertRoundTrip(pair, 100);
                }
            }
        }
    }

    @Test
    public void clientWithoutCertificates() throws Exception {
        for (String family : FAMILIES) {
            EnginePair wanted = pair(family);
            wanted.server.setWantClientAuth(true);
            wanted.handshake();
            assertNoPeer(wanted.server.getSession());
            assertRoundTrip(wanted, 10);

            EnginePair needed = pair(family);
            needed.server.setNeedClientAuth(true);
            assertTrue(needed.handshakeExpectingFailure() instanceof SSLHandshakeException);
            SSLException atClient = needed.deliverAlert(needed.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("received alert"));
        }
    }

    /** The key agreement needs the encryption certificate of the client, whatever the server's settings say. */
    @Test
    public void ecdheAuthenticatesTheClient() throws Exception {
        for (String family : FAMILIES) {
            EnginePair pair = mutual(family, ECDHE_GCM);
            assertFalse(pair.server.getNeedClientAuth() || pair.server.getWantClientAuth());
            pair.handshake();
            assertArrayEquals(TlcpPki.client().certificates(), pair.server.getSession().getPeerCertificates());

            EnginePair without = pair(family);
            setSuites(without, ECDHE_GCM);
            SSLException failure = without.handshakeExpectingFailure();
            assertTrue(failure.getMessage(), failure.getMessage().contains(ECDHE_GCM)
                && failure.getMessage().contains("provides no pair of SM2 certificates"));
            SSLException atServer = without.deliverAlert(without.client);
            assertTrue(atServer.getMessage(), atServer.getMessage().contains("received alert"));
        }
    }

    /** With an ECC suite the signing certificate is all a client needs. */
    @Test
    public void clientWithSigningCertificateOnly() throws Exception {
        for (String family : FAMILIES) {
            TestPki.Identity signing = TlcpPki.client().signing;
            EnginePair pair = pair(TlcpPki.context(family, signing), TlcpPki.context(family, TlcpPki.server().both()));
            pair.server.setNeedClientAuth(true);
            pair.handshake();
            assertArrayEquals(signing.chain, pair.server.getSession().getPeerCertificates());
            assertArrayEquals(signing.chain, pair.client.getSession().getLocalCertificates());

            EnginePair ecdhe = pair(TlcpPki.context(family, signing), TlcpPki.context(family, TlcpPki.server().both()));
            setSuites(ecdhe, ECDHE_CBC);
            assertTrue(ecdhe.handshakeExpectingFailure() instanceof SSLHandshakeException);
        }
    }

    /**
     * A client that sends an empty Certificate message and goes on with an ECDHE suite. The server
     * wants client authentication without insisting on it, so the message as such is fine, but then
     * there is no key to agree with.
     */
    @Test
    public void ecdheWithEmptyClientCertificate() throws Exception {
        for (boolean want : new boolean[] {true, false}) {
            SSLEngine server = TlcpPki.context("TLCP", TlcpPki.server().both()).createSSLEngine();
            server.setUseClientMode(false);
            server.setEnabledCipherSuites(new String[] {ECDHE_GCM});
            server.setWantClientAuth(want);
            server.beginHandshake();

            ByteArrayOutputStream hello = new ByteArrayOutputStream();
            hello.write(new byte[] {1, 1});
            hello.write(random(32, 1));
            // no session, one suite, null compression
            hello.write(new byte[] {0, 0, 2, (byte) 0xe0, 0x51, 1, 0});
            feed(server, handshakeRecord(1, hello.toByteArray()));
            int flight = drain(server);
            assertTrue("the flight up to ServerHelloDone, " + flight + " bytes", flight > 500);
            assertEquals(HandshakeStatus.NEED_UNWRAP, server.getHandshakeStatus());

            KeyPair ephemeral = TlcpPki.generateKeyPair();
            byte[] encoded = ephemeral.getPublic().getEncoded();
            ByteArrayOutputStream exchange = new ByteArrayOutputStream();
            exchange.write(new byte[] {3, 0, 41, 65});
            exchange.write(encoded, encoded.length - 65, 65);
            SSLException failure = assertThrows(SSLException.class, () -> {
                feed(server, handshakeRecord(11, new byte[3]));
                feed(server, handshakeRecord(16, exchange.toByteArray()));
            });
            assertTrue(failure.toString(), failure instanceof SSLHandshakeException);
            assertTrue("an alert is left for the client", drain(server) > 0);
            assertTrue(server.isInboundDone() && server.isOutboundDone());
            assertFalse(server.getSession().isValid());
        }
    }

    private static byte[] handshakeRecord(int type, byte[] body) {
        ByteBuffer record = ByteBuffer.allocate(9 + body.length);
        record.put((byte) 22).put((byte) 1).put((byte) 1).putShort((short) (4 + body.length));
        record.putInt(type << 24 | body.length).put(body);
        return record.array();
    }

    private static void feed(SSLEngine engine, byte[] record) throws SSLException {
        ByteBuffer input = ByteBuffer.wrap(record);
        engine.unwrap(input, ByteBuffer.allocate(1 << 15));
        assertFalse(input.hasRemaining());
    }

    private static int drain(SSLEngine engine) throws SSLException {
        int bytes = 0;
        while (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
            bytes += engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(1 << 15)).bytesProduced();
        }
        return bytes;
    }

    // ---- trust -------------------------------------------------------------------------------

    @Test
    public void untrustedServerIsRejected() throws Exception {
        TlcpPki.Pair rogue = TlcpPki.pair(TlcpPki.otherRoot(), "localhost", "localhost");
        for (String family : FAMILIES) {
            EnginePair pair = pair(TlcpPki.context(family), TlcpPki.context(family, rogue.both()));
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
            SSLException atServer = pair.deliverAlert(pair.client);
            assertTrue(atServer.getMessage(), atServer.getMessage().contains("unknown_ca"));
        }
    }

    /** The signing certificate is in order, the encryption certificate comes from a CA nobody trusts. */
    @Test
    public void encryptionCertificateOfAnotherCaIsRejected() throws Exception {
        TestPki.Identity rogue = TlcpPki.issue(TlcpPki.otherRoot(), "localhost", TlcpPki.ENCRYPT, "localhost");
        // The rogue CA goes by the name of the trusted one.
        TestPki.Authority impostor = new TestPki.Authority(TlcpPki.intermediate().name,
            TlcpPki.generateKeyPair(), TlcpPki.intermediate().certificate, TlcpPki.intermediate().chain);
        TestPki.Identity sameName = TlcpPki.issue(impostor, "localhost", TlcpPki.ENCRYPT, "localhost");
        for (String family : FAMILIES) {
            for (TestPki.Identity encryption : new TestPki.Identity[] {rogue, sameName}) {
                for (boolean plain : new boolean[] {false, true}) {
                    TrustManager[] trust = plain ? TestPki.plainTrustManagers(TlcpPki.trustRoot())
                        : TlcpPki.trustRoot();
                    EnginePair atClient = pair(TestPki.hitlsContext(family, null, trust),
                        TlcpPki.context(family, TlcpPki.server().signing, encryption));
                    SSLException failure = atClient.handshakeExpectingFailure();
                    assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
                    assertTrue(atClient.deliverAlert(atClient.client).getMessage().contains("received alert"));

                    EnginePair atServer = pair(TlcpPki.context(family, TlcpPki.client().signing, encryption),
                        TestPki.hitlsContext(family, TestPki.keyManagers(TlcpPki.server().both()), trust));
                    setSuites(atServer, ECDHE_GCM);
                    failure = atServer.handshakeExpectingFailure();
                    assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
                    assertTrue(atServer.deliverAlert(atServer.server).getMessage().contains("received alert"));
                }
            }
        }
    }

    /**
     * Pairs that no proper server presents. They are turned down before the trust manager has a
     * say, or although it has none against them.
     */
    @Test
    public void unsuitablePairsOfTheServerAreRejected() throws Exception {
        KeyPair shared = TlcpPki.generateKeyPair();
        KeyPair p256 = TestPki.generateKeyPair(TestPki.EC);
        X509Certificate signing = TlcpPki.server().signing.leaf();
        X509Certificate encryption = TlcpPki.server().encryption.leaf();
        Object[][] cases = {
            {"have the same key", certificate(shared, TlcpPki.SIGN), certificate(shared, TlcpPki.ENCRYPT)},
            {"encryption certificate of the peer has no SM2 key", signing, certificate(p256, TlcpPki.ENCRYPT)},
            // The stack sees to these by itself.
            {"", certificate(p256, TlcpPki.SIGN), encryption},
            {"", encryption, signing},
            {"", signing, signing},
            {"", signing, null},
            {"", certificate(shared, TlcpPki.NO_KEY_USAGE), encryption},
        };
        for (Object[] row : cases) {
            SSLException failure = afterServerCertificates((X509Certificate) row[1], (X509Certificate) row[2]);
            assertNotNull(row[0].toString(), failure);
            assertTrue(failure.getMessage(), failure.getMessage().contains(row[0].toString()));
        }
        assertNull("the pair is in order", afterServerCertificates(signing, encryption));
    }

    private static X509Certificate certificate(KeyPair keyPair, int keyUsage) {
        return TlcpPki.issue(TlcpPki.intermediate(), "localhost", keyPair, keyUsage, true).leaf();
    }

    /** Trusts everybody, so that only the provider and the stack are left to object. */
    private static TrustManager[] trustEverybody() {
        return new TrustManager[] {new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }};
    }

    /** Hands an engine a Certificate message and returns how it failed, or null if it did not. */
    private static SSLException sendCertificates(SSLEngine engine, X509Certificate... certificates) throws Exception {
        ByteArrayOutputStream list = new ByteArrayOutputStream();
        for (X509Certificate certificate : certificates) {
            if (certificate != null) {
                byte[] encoded = certificate.getEncoded();
                list.write(new byte[] {0, (byte) (encoded.length >> 8), (byte) encoded.length});
                list.write(encoded);
            }
        }
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        message.write(new byte[] {0, (byte) (list.size() >> 8), (byte) list.size()});
        message.write(list.toByteArray());
        try {
            feed(engine, handshakeRecord(11, message.toByteArray()));
        } catch (SSLException e) {
            assertTrue("an alert is left for the peer", drain(engine) > 0);
            return e;
        }
        return null;
    }

    /** Runs a server up to the Certificate message of a client and returns how it failed. */
    private static SSLException afterClientCertificates(int suite, X509Certificate... certificates) throws Exception {
        SSLEngine server = TestPki.hitlsContext("TLCP", TestPki.keyManagers(TlcpPki.server().both()),
            trustEverybody()).createSSLEngine();
        server.setUseClientMode(false);
        server.setEnabledCipherSuites(server.getSupportedCipherSuites());
        server.setNeedClientAuth(true);
        server.beginHandshake();
        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        hello.write(new byte[] {1, 1});
        hello.write(random(32, 3));
        // no session, one suite, null compression
        hello.write(new byte[] {0, 0, 2, (byte) (suite >> 8), (byte) suite, 1, 0});
        feed(server, handshakeRecord(1, hello.toByteArray()));
        assertTrue("the flight up to ServerHelloDone", drain(server) > 500);
        return sendCertificates(server, certificates);
    }

    /** Runs a client up to the Certificate message of a server and returns how it failed. */
    private static SSLException afterServerCertificates(X509Certificate... certificates) throws Exception {
        SSLEngine client = TestPki.hitlsContext("TLCP", null, trustEverybody()).createSSLEngine();
        client.setUseClientMode(true);
        client.beginHandshake();
        assertTrue(drain(client) > 0);
        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        hello.write(new byte[] {1, 1});
        hello.write(random(32, 2));
        // no session, TLS_ECC_SM4_GCM_SM3, null compression
        hello.write(new byte[] {0, (byte) 0xe0, 0x53, 0});
        feed(client, handshakeRecord(2, hello.toByteArray()));
        return sendCertificates(client, certificates);
    }

    /**
     * The same for a client, at a server that trusts everybody. Above all, an encryption certificate
     * must not authenticate anybody: others than its owner may hold a copy of that key.
     */
    @Test
    public void unsuitableCertificatesOfTheClientAreRejected() throws Exception {
        final int ecc = 0xe053;
        final int ecdhe = 0xe051;
        KeyPair shared = TlcpPki.generateKeyPair();
        KeyPair p256 = TestPki.generateKeyPair(TestPki.EC);
        X509Certificate signing = TlcpPki.client().signing.leaf();
        X509Certificate encryption = TlcpPki.client().encryption.leaf();
        // The stack sees to the signing certificate by itself.
        X509Certificate[] signers = {encryption, certificate(shared, TlcpPki.NO_KEY_USAGE),
            certificate(p256, TlcpPki.SIGN),
            certificate(TestPki.generateKeyPair(TestPki.RSA), TlcpPki.SIGN)};
        for (int suite : new int[] {ecc, ecdhe}) {
            for (X509Certificate signer : signers) {
                assertNotNull(afterClientCertificates(suite, signer, null));
                assertNotNull(afterClientCertificates(suite, signer, encryption));
            }
            assertNotNull(afterClientCertificates(suite, encryption, signing));
            assertNull("the pair is in order", afterClientCertificates(suite, signing, encryption));
        }

        Object[][] pairs = {
            {"have the same key", certificate(shared, TlcpPki.SIGN), certificate(shared, TlcpPki.ENCRYPT)},
            {"encryption certificate of the peer has no SM2 key", signing, certificate(p256, TlcpPki.ENCRYPT)},
            {"", signing, null},
        };
        for (Object[] row : pairs) {
            X509Certificate first = (X509Certificate) row[1];
            X509Certificate second = (X509Certificate) row[2];
            SSLException failure = afterClientCertificates(ecdhe, first, second);
            assertNotNull(row[0].toString(), failure);
            assertTrue(failure.getMessage(), failure.getMessage().contains(row[0].toString()));
            assertNull("an ECC suite has no use for the second one", afterClientCertificates(ecc, first, second));
        }
    }

    @Test
    public void expiredCertificatesAreRejected() throws Exception {
        TestPki.Identity signing = TlcpPki.issue(TlcpPki.intermediate(), "localhost", TlcpPki.SIGN, false, "localhost");
        TestPki.Identity encryption = TlcpPki.issue(TlcpPki.intermediate(), "localhost", TlcpPki.ENCRYPT, false,
            "localhost");
        TestPki.Identity[][] pairs = {
            {signing, TlcpPki.server().encryption}, {TlcpPki.server().signing, encryption}};
        for (String family : FAMILIES) {
            for (TestPki.Identity[] expired : pairs) {
                EnginePair atClient = pair(TlcpPki.context(family), TlcpPki.context(family, expired));
                SSLException failure = atClient.handshakeExpectingFailure();
                assertTrue(failure.toString(), hasCause(failure, CertificateExpiredException.class)
                    || hasCause(failure, CertificateException.class));
                SSLException alert = atClient.deliverAlert(atClient.client);
                assertTrue(alert.getMessage(), alert.getMessage().contains("certificate_expired"));

                EnginePair atServer = pair(TlcpPki.context(family, expired),
                    TlcpPki.context(family, TlcpPki.server().both()));
                setSuites(atServer, ECDHE_GCM);
                failure = atServer.handshakeExpectingFailure();
                assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
                alert = atServer.deliverAlert(atServer.server);
                assertTrue(alert.getMessage(), alert.getMessage().contains("certificate_expired"));
            }
        }
    }

    /** openHiTLS' own test certificates, among others, name the two roles in the subject. */
    @Test
    public void subjectsMayDiffer() throws Exception {
        TestPki.Identity signing = TlcpPki.issue(TlcpPki.intermediate(), "server sign", TlcpPki.SIGN, "localhost");
        TestPki.Identity encryption = TlcpPki.issue(TlcpPki.intermediate(), "server enc", TlcpPki.ENCRYPT);
        for (String family : FAMILIES) {
            for (String suite : new String[] {ECC_GCM, ECDHE_GCM}) {
                EnginePair pair = pair(TlcpPki.context(family, signing, encryption),
                    TlcpPki.context(family, signing, encryption));
                setSuites(pair, suite);
                setEndpointIdentification(pair.client, "HTTPS");
                pair.handshake();
                X509Certificate[] expected = new TlcpPki.Pair(signing, encryption).certificates();
                assertArrayEquals(expected, pair.client.getSession().getPeerCertificates());
            }
        }
    }

    private static void setEndpointIdentification(SSLEngine engine, String algorithm) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm(algorithm);
        engine.setSSLParameters(parameters);
    }

    /** The host name is looked for in the signing certificate, with both kinds of trust manager. */
    @Test
    public void endpointIdentification() throws Exception {
        TestPki.Identity otherSigning = TlcpPki.issue(TlcpPki.intermediate(), "other", TlcpPki.SIGN, "other.example");
        for (String family : FAMILIES) {
            for (TrustManager[] trust : new TrustManager[][] {
                    TlcpPki.trustRoot(), TestPki.plainTrustManagers(TlcpPki.trustRoot())}) {
                SSLContext client = TestPki.hitlsContext(family, null, trust);
                EnginePair matching = pair(client, TlcpPki.context(family, TlcpPki.server().both()));
                setEndpointIdentification(matching.client, "HTTPS");
                matching.handshake();

                EnginePair other = pair(client,
                    TlcpPki.context(family, otherSigning, TlcpPki.server().encryption));
                setEndpointIdentification(other.client, "HTTPS");
                SSLException failure = other.handshakeExpectingFailure();
                assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
                EnginePair unchecked = pair(client,
                    TlcpPki.context(family, otherSigning, TlcpPki.server().encryption));
                unchecked.handshake();
            }
        }
    }

    /** A client asks its trust manager about both certificates, a server about the signing certificate. */
    @Test
    public void trustManagerIsAsked() throws Exception {
        for (String family : FAMILIES) {
            for (String suite : new String[] {ECC_GCM, ECDHE_GCM}) {
                TestPki.CountingTrustManager client = new TestPki.CountingTrustManager(TlcpPki.trustRoot());
                TestPki.CountingTrustManager server = new TestPki.CountingTrustManager(TlcpPki.trustRoot());
                EnginePair pair = pair(
                    TestPki.hitlsContext(family, TestPki.keyManagers(TlcpPki.client().both()), client.asArray()),
                    TestPki.hitlsContext(family, TestPki.keyManagers(TlcpPki.server().both()), server.asArray()));
                setSuites(pair, suite);
                pair.server.setNeedClientAuth(true);
                pair.handshake();
                assertEquals(2, client.serverChecks.get());
                assertEquals(0, client.clientChecks.get());
                assertEquals(1, server.clientChecks.get());
                assertEquals(0, server.serverChecks.get());
            }
        }
    }

    /** Certificates that are trusted themselves, without a CA. */
    @Test
    public void selfSignedCertificates() throws Exception {
        TlcpPki.Pair server = TlcpPki.selfSignedPair("localhost");
        TlcpPki.Pair client = TlcpPki.selfSignedPair("client");
        TrustManager[] trust = TestPki.trustManagers(server.signing.leaf(), server.encryption.leaf(),
            client.signing.leaf(), client.encryption.leaf());
        TrustManager[] signingOnly = TestPki.trustManagers(server.signing.leaf(), client.signing.leaf());
        for (String family : FAMILIES) {
            for (String suite : new String[] {ECC_GCM, ECDHE_GCM}) {
                EnginePair pair = pair(TestPki.hitlsContext(family, TestPki.keyManagers(client.both()), trust),
                    TestPki.hitlsContext(family, TestPki.keyManagers(server.both()), trust));
                setSuites(pair, suite);
                pair.server.setNeedClientAuth(true);
                pair.handshake();
                assertArrayEquals(server.certificates(), pair.client.getSession().getPeerCertificates());
                assertRoundTrip(pair, 10);
            }
            EnginePair atClient = pair(TestPki.hitlsContext(family, null, signingOnly),
                TestPki.hitlsContext(family, TestPki.keyManagers(server.both()), trust));
            assertTrue(hasCause(atClient.handshakeExpectingFailure(), CertificateException.class));
            EnginePair atServer = pair(TestPki.hitlsContext(family, TestPki.keyManagers(client.both()), trust),
                TestPki.hitlsContext(family, TestPki.keyManagers(server.both()), signingOnly));
            setSuites(atServer, ECDHE_GCM);
            assertTrue(hasCause(atServer.handshakeExpectingFailure(), CertificateException.class));
        }
    }

    /** A trust manager without accepted issuers decides alone, for the encryption certificate as well. */
    @Test
    public void trustManagerWithoutIssuers() throws Exception {
        TlcpPki.Pair server = TlcpPki.selfSignedPair("localhost");
        TlcpPki.Pair client = TlcpPki.selfSignedPair("client");
        for (final boolean acceptEncryption : new boolean[] {true, false}) {
            X509TrustManager trust = new X509TrustManager() {
                private void check(X509Certificate[] chain) throws CertificateException {
                    if (!acceptEncryption && !TlcpCertificates.canSign(chain[0])) {
                        throw new CertificateException("not this one");
                    }
                }

                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    check(chain);
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    check(chain);
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            };
            for (boolean clientSide : new boolean[] {true, false}) {
                TrustManager[] own = {trust};
                TrustManager[] all = TestPki.trustManagers(server.signing.leaf(), server.encryption.leaf(),
                    client.signing.leaf(), client.encryption.leaf());
                EnginePair pair = pair(
                    TestPki.hitlsContext("TLCP", TestPki.keyManagers(client.both()), clientSide ? own : all),
                    TestPki.hitlsContext("TLCP", TestPki.keyManagers(server.both()), clientSide ? all : own));
                setSuites(pair, ECDHE_GCM);
                if (acceptEncryption) {
                    pair.handshake();
                } else {
                    SSLException failure = pair.handshakeExpectingFailure();
                    assertTrue(failure.getMessage(), failure.getMessage().contains("not this one"));
                }
            }
        }
    }

    /** The JDK can read SM2 certificates only if this provider comes before its own. */
    @Test
    public void providerOrderIsExplained() throws Exception {
        byte[] certificate = TlcpPki.encodedCertificate();
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        Provider provider = Security.getProvider(TlcpPki.HITLS);
        Security.removeProvider(TlcpPki.HITLS);
        Security.addProvider(provider);
        try {
            CertificateException failure = assertThrows(CertificateException.class,
                () -> factory.generateCertificate(new ByteArrayInputStream(certificate)));
            CertificateException explained = TlcpCertificates.parseFailure(failure);
            assertTrue(explained.getMessage(), explained.getMessage().contains("HITLS4J provider ahead of SunEC"));
            assertSame(failure, explained.getCause());
        } finally {
            Security.removeProvider(TlcpPki.HITLS);
            Security.insertProviderAt(provider, 1);
        }
        assertNotNull(factory.generateCertificate(new ByteArrayInputStream(certificate)));
        CertificateException other = new CertificateException("not about the order");
        assertSame(other, TlcpCertificates.parseFailure(other));
    }

    // ---- choice of the local certificates ----------------------------------------------------

    @Test
    public void serverWithoutPair() throws Exception {
        TlcpPki.Pair pair = TlcpPki.server();
        KeyPair shared = TlcpPki.generateKeyPair();
        TestPki.Identity[][] incomplete = {
            {},
            {pair.signing},
            {pair.encryption},
            // SM2 is required
            {TestPki.server(TestPki.EC), TestPki.server(TestPki.RSA)},
            // the key usage extension is required
            {pair.signing, TlcpPki.issue(TlcpPki.intermediate(), "localhost", TlcpPki.NO_KEY_USAGE)},
            // two certificates for one key
            {TlcpPki.issue(TlcpPki.intermediate(), "localhost", shared, TlcpPki.SIGN, true),
                TlcpPki.issue(TlcpPki.intermediate(), "localhost", shared, TlcpPki.ENCRYPT, true)},
        };
        for (String family : FAMILIES) {
            for (int i = 0; i < incomplete.length; i++) {
                EnginePair engines = pair(TlcpPki.context(family), TlcpPki.context(family, incomplete[i]));
                SSLException failure = engines.handshakeExpectingFailure();
                assertTrue(family + " " + i + ": " + failure, failure instanceof SSLHandshakeException
                    && failure.getMessage().contains("provides no pair of SM2 certificates"));
                SSLException atClient = engines.deliverAlert(engines.server);
                assertTrue(atClient.getMessage(), atClient.getMessage().contains("handshake_failure"));
            }
        }
    }

    /** Out of a mixed key store comes the pair that belongs together, in whatever order it is listed. */
    @Test
    public void pairIsFoundAmongOtherCertificates() throws Exception {
        TlcpPki.Pair good = TlcpPki.server();
        TlcpPki.Pair foreign = TlcpPki.pair(TlcpPki.newIntermediate("Another SM2 CA", TlcpPki.root()), "elsewhere");
        TestPki.Identity[] store = {
            TestPki.server(TestPki.EC),
            TestPki.server(TestPki.RSA),
            TlcpPki.issue(TlcpPki.intermediate(), "localhost", TlcpPki.SIGN, false, "localhost"),
            TlcpPki.issue(TlcpPki.intermediate(), "localhost", TlcpPki.ENCRYPT, false, "localhost"),
            foreign.encryption,
            good.encryption,
            good.signing,
        };
        for (String algorithm : new String[] {"SunX509", "PKIX"}) {
            for (int rotation = 0; rotation < store.length; rotation++) {
                Collections.rotate(Arrays.asList(store), 1);
                SSLContext server = TestPki.hitlsContext("TLCP", TestPki.keyManagers(algorithm, store),
                    TlcpPki.trustRoot());
                EnginePair pair = EnginePair.tls(TlcpPki.context("TLCP"), server);
                pair.handshake();
                assertArrayEquals(algorithm + ", rotation " + rotation, good.certificates(),
                    pair.client.getSession().getPeerCertificates());
            }
        }
    }

    /** The alias a key manager chooses, for instance by server name, decides between several pairs. */
    @Test
    public void keyManagerChoosesThePair() throws Exception {
        final TlcpPki.Pair[] pairs = {
            TlcpPki.pair(TlcpPki.intermediate(), "a", "a.example"),
            TlcpPki.pair(TlcpPki.intermediate(), "b", "b.example")};
        for (final int wanted : new int[] {0, 1}) {
            for (final boolean encryptionAlias : new boolean[] {false, true}) {
                X509KeyManager keyManager = new X509KeyManager() {
                    private final String[] aliases = {"0s", "0e", "1s", "1e"};

                    private TestPki.Identity identity(String alias) {
                        TlcpPki.Pair pair = pairs[alias.charAt(0) - '0'];
                        return alias.charAt(1) == 's' ? pair.signing : pair.encryption;
                    }

                    @Override
                    public String[] getClientAliases(String keyType, Principal[] issuers) {
                        return aliases;
                    }

                    @Override
                    public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
                        return wanted + (encryptionAlias ? "e" : "s");
                    }

                    @Override
                    public String[] getServerAliases(String keyType, Principal[] issuers) {
                        return aliases;
                    }

                    @Override
                    public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
                        return wanted + (encryptionAlias ? "e" : "s");
                    }

                    @Override
                    public X509Certificate[] getCertificateChain(String alias) {
                        return identity(alias).chain;
                    }

                    @Override
                    public PrivateKey getPrivateKey(String alias) {
                        return identity(alias).key;
                    }
                };
                SSLContext context = TestPki.hitlsContext("TLCP", new KeyManager[] {keyManager}, TlcpPki.trustRoot());
                EnginePair pair = EnginePair.tls(context, context);
                setSuites(pair, ECDHE_GCM);
                pair.handshake();
                assertArrayEquals(pairs[wanted].certificates(), pair.client.getSession().getPeerCertificates());
                assertArrayEquals(pairs[wanted].certificates(), pair.server.getSession().getPeerCertificates());
            }
        }
    }

    /** A key manager that lists aliases but chooses none does not want to authenticate. */
    @Test
    public void keyManagerDeclines() throws Exception {
        final X509KeyManager delegate = (X509KeyManager) TestPki.keyManagers(TlcpPki.client().both())[0];
        X509KeyManager declining = new X509KeyManager() {
            @Override
            public String[] getClientAliases(String keyType, Principal[] issuers) {
                return delegate.getClientAliases(keyType, issuers);
            }

            @Override
            public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
                return null;
            }

            @Override
            public String[] getServerAliases(String keyType, Principal[] issuers) {
                return delegate.getServerAliases(keyType, issuers);
            }

            @Override
            public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
                return null;
            }

            @Override
            public X509Certificate[] getCertificateChain(String alias) {
                return delegate.getCertificateChain(alias);
            }

            @Override
            public PrivateKey getPrivateKey(String alias) {
                return delegate.getPrivateKey(alias);
            }
        };
        for (String family : FAMILIES) {
            SSLContext context = TestPki.hitlsContext(family, new KeyManager[] {declining}, TlcpPki.trustRoot());
            EnginePair wanted = pair(context, TlcpPki.context(family, TlcpPki.server().both()));
            wanted.server.setWantClientAuth(true);
            wanted.handshake();
            assertNoPeer(wanted.server.getSession());
            assertNull(wanted.client.getSession().getLocalCertificates());

            EnginePair ecdhe = pair(context, TlcpPki.context(family, TlcpPki.server().both()));
            setSuites(ecdhe, ECDHE_GCM);
            assertTrue(ecdhe.handshakeExpectingFailure() instanceof SSLHandshakeException);
            assertTrue(pair(TlcpPki.context(family), context).handshakeExpectingFailure()
                instanceof SSLHandshakeException);
        }
    }

    /** What a client's key manager can learn from the handshake session when the server asks for a certificate. */
    @Test
    public void handshakeSessionSeenByTheKeyManager() throws Exception {
        for (final String family : FAMILIES) {
            final X509ExtendedKeyManager delegate =
                (X509ExtendedKeyManager) TestPki.keyManagers(TlcpPki.client().both())[0];
            final List<String> seen = new ArrayList<>();
            X509ExtendedKeyManager keyManager = new X509ExtendedKeyManager() {
                @Override
                public String[] getClientAliases(String keyType, Principal[] issuers) {
                    return delegate.getClientAliases(keyType, issuers);
                }

                @Override
                public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
                    ExtendedSSLSession session = (ExtendedSSLSession) engine.getHandshakeSession();
                    seen.add(session.getProtocol());
                    seen.add(session.getCipherSuite());
                    seen.addAll(Arrays.asList(session.getPeerSupportedSignatureAlgorithms()));
                    seen.addAll(Arrays.asList(keyType));
                    return delegate.chooseEngineClientAlias(keyType, issuers, engine);
                }

                @Override
                public String[] getServerAliases(String keyType, Principal[] issuers) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public X509Certificate[] getCertificateChain(String alias) {
                    return delegate.getCertificateChain(alias);
                }

                @Override
                public PrivateKey getPrivateKey(String alias) {
                    return delegate.getPrivateKey(alias);
                }
            };
            EnginePair pair = pair(TestPki.hitlsContext(family, new KeyManager[] {keyManager}, TlcpPki.trustRoot()),
                TlcpPki.context(family, TlcpPki.server().both()));
            pair.server.setNeedClientAuth(true);
            pair.handshake();
            assertEquals(Arrays.asList(family + "v1.1", ECC_GCM, "SM3withSM2", "EC"), seen);
        }
    }

    /** Each certificate has a CA of its own below the common root. Both CA certificates are sent. */
    @Test
    public void certificatesOfDifferentIssuers() throws Exception {
        TestPki.Authority signingCa = TlcpPki.newIntermediate("SM2 signing CA", TlcpPki.root());
        TestPki.Authority encryptionCa = TlcpPki.newIntermediate("SM2 encryption CA", TlcpPki.root());
        TestPki.Identity signing = TlcpPki.issue(signingCa, "localhost", TlcpPki.SIGN, "localhost");
        TestPki.Identity encryption = TlcpPki.issue(encryptionCa, "localhost", TlcpPki.ENCRYPT, "localhost");
        for (String family : FAMILIES) {
            EnginePair pair = pair(TlcpPki.context(family), TlcpPki.context(family, signing, encryption));
            pair.handshake();
            assertArrayEquals(new X509Certificate[] {signing.leaf(), encryption.leaf(), signingCa.certificate,
                encryptionCa.certificate}, pair.client.getSession().getPeerCertificates());
        }
    }

    // ---- extensions --------------------------------------------------------------------------

    @Test
    public void serverNameAndApplicationProtocol() throws Exception {
        for (String family : FAMILIES) {
            EnginePair pair = pair(family);
            TestPki.RecordingSniMatcher matcher = new TestPki.RecordingSniMatcher();
            SSLParameters server = pair.server.getSSLParameters();
            server.setSNIMatchers(Collections.<SNIMatcher>singletonList(matcher));
            PlatformApi.setApplicationProtocols(server, new String[] {"h2", "http/1.1"});
            pair.server.setSSLParameters(server);
            SSLParameters client = pair.client.getSSLParameters();
            client.setServerNames(Collections.<SNIServerName>singletonList(new SNIHostName("tlcp.example")));
            PlatformApi.setApplicationProtocols(client, new String[] {"http/1.1"});
            pair.client.setSSLParameters(client);
            pair.handshake();
            assertEquals("tlcp.example", matcher.seen);
            assertEquals("http/1.1", ((HiTlsEngine) pair.client).getApplicationProtocol());
            assertEquals("http/1.1", ((HiTlsEngine) pair.server).getApplicationProtocol());

            EnginePair refused = pair(family);
            server = refused.server.getSSLParameters();
            server.setSNIMatchers(Collections.<SNIMatcher>singletonList(
                SNIHostName.createSNIMatcher("other\\.example")));
            refused.server.setSSLParameters(server);
            refused.client.setSSLParameters(client);
            refused.handshakeExpectingFailure();
            SSLException atClient = refused.deliverAlert(refused.server);
            assertTrue(atClient.getMessage(), atClient.getMessage().contains("unrecognized_name"));
        }
    }

    // ---- resumption --------------------------------------------------------------------------

    @Test
    public void sessionResumption() throws Exception {
        for (String family : FAMILIES) {
            for (String suite : new String[] {ECC_GCM, ECDHE_CBC}) {
                for (boolean mutual : new boolean[] {false, true}) {
                    if (!mutual && suite.contains("ECDHE")) {
                        continue;
                    }
                    String label = family + " " + suite + (mutual ? " mutual" : "");
                    TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TlcpPki.trustRoot());
                    SSLContext client = TestPki.hitlsContext(family,
                        mutual ? TestPki.keyManagers(TlcpPki.client().both()) : null, trust.asArray());
                    SSLContext server = TlcpPki.context(family, TlcpPki.server().both());
                    EnginePair[] pairs = new EnginePair[3];
                    for (int i = 0; i < pairs.length; i++) {
                        pairs[i] = pair(client, server);
                        setSuites(pairs[i], suite);
                        pairs[i].server.setNeedClientAuth(mutual);
                        pairs[i].handshake();
                        assertEquals(label + ": the trust manager is asked once", 2, trust.serverChecks.get());
                        assertRoundTrip(pairs[i], 100);
                        pairs[i].close(pairs[i].client);
                    }
                    assertTrue(label, pairs[1].toClient.bytes < pairs[0].toClient.bytes / 2);
                    for (EnginePair resumed : pairs) {
                        SSLSession session = resumed.client.getSession();
                        assertEquals(label, family + "v1.1", session.getProtocol());
                        assertEquals(label, suite, session.getCipherSuite());
                        assertArrayEquals(label, pairs[0].client.getSession().getId(), session.getId());
                        assertArrayEquals(label, TlcpPki.server().certificates(), session.getPeerCertificates());
                        assertArrayEquals(label, TlcpPki.server().certificates(),
                            resumed.server.getSession().getLocalCertificates());
                        if (mutual) {
                            assertArrayEquals(label, TlcpPki.client().certificates(), session.getLocalCertificates());
                            assertArrayEquals(label, suite.contains("ECDHE") ? TlcpPki.client().certificates()
                                : signingOnly(TlcpPki.client()), resumed.server.getSession().getPeerCertificates());
                        } else {
                            assertNoPeer(resumed.server.getSession());
                        }
                    }
                }
            }
        }
    }

    /** The server acknowledges the name, so the session keeps it and can be offered under it again. */
    @Test
    public void sessionResumptionWithServerName() throws Exception {
        for (String family : FAMILIES) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TlcpPki.trustRoot());
            SSLContext client = TestPki.hitlsContext(family, null, trust.asArray());
            SSLContext server = TlcpPki.context(family, TlcpPki.server().both());
            String[] names = {"one.example", "one.example", "two.example"};
            int[] checks = {2, 2, 4};
            for (int i = 0; i < names.length; i++) {
                EnginePair pair = pair(client, server);
                TestPki.RecordingSniMatcher matcher = new TestPki.RecordingSniMatcher();
                SSLParameters parameters = pair.server.getSSLParameters();
                parameters.setSNIMatchers(Collections.<SNIMatcher>singletonList(matcher));
                pair.server.setSSLParameters(parameters);
                parameters = pair.client.getSSLParameters();
                parameters.setServerNames(Collections.<SNIServerName>singletonList(new SNIHostName(names[i])));
                pair.client.setSSLParameters(parameters);
                pair.handshake();
                assertEquals(names[i], matcher.seen);
                assertEquals(family + ", connection " + i, checks[i], trust.serverChecks.get());
                assertRoundTrip(pair, 10);
            }
        }
    }

    /** The server lets go of the session, so the next handshake is a full one with nothing left of the old. */
    @Test
    public void declinedResumption() throws Exception {
        for (String family : FAMILIES) {
            SSLContext withCertificate = TlcpPki.context(family, TlcpPki.client().both());
            SSLContext server = TlcpPki.context(family, TlcpPki.server().both());
            EnginePair first = pair(withCertificate, server);
            first.server.setWantClientAuth(true);
            first.handshake();
            assertArrayEquals(signingOnly(TlcpPki.client()), first.server.getSession().getPeerCertificates());

            // The suite of the session is not enabled any more.
            EnginePair second = pair(withCertificate, server);
            second.server.setEnabledCipherSuites(new String[] {ECC_CBC});
            second.handshake();
            assertEquals(ECC_CBC, second.client.getSession().getCipherSuite());
            assertFalse(Arrays.equals(first.client.getSession().getId(), second.client.getSession().getId()));
            assertNoPeer(second.server.getSession());

            // An invalidated session is not offered.
            second.client.getSession().invalidate();
            EnginePair third = pair(withCertificate, server);
            third.handshake();
            assertFalse(Arrays.equals(second.client.getSession().getId(), third.client.getSession().getId()));
            assertNoPeer(third.server.getSession());
        }
    }

    @Test
    public void resumedSessionWithoutClientCertificate() throws Exception {
        for (String family : FAMILIES) {
            SSLContext client = TlcpPki.context(family);
            SSLContext server = TlcpPki.context(family, TlcpPki.server().both());
            pair(client, server).handshake();
            EnginePair pair = pair(client, server);
            pair.server.setNeedClientAuth(true);
            assertTrue(pair.handshakeExpectingFailure() instanceof SSLHandshakeException);
        }
    }

    // ---- policy ------------------------------------------------------------------------------

    /** Rejects algorithms by name; keys by the name of their algorithm. */
    private static class Rejecting implements AlgorithmConstraints {
        private final String name;

        Rejecting(String name) {
            this.name = name.toUpperCase(Locale.ROOT);
        }

        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, AlgorithmParameters parameters) {
            return !algorithm.toUpperCase(Locale.ROOT).equals(name);
        }

        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, Key key) {
            return permits(primitives, key.getAlgorithm(), null);
        }

        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, Key key,
                AlgorithmParameters parameters) {
            return permits(primitives, algorithm, parameters) && permits(primitives, key);
        }
    }

    private static void constrain(SSLEngine engine, AlgorithmConstraints constraints) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setAlgorithmConstraints(constraints);
        engine.setSSLParameters(parameters);
    }

    @Test
    public void algorithmConstraints() throws Exception {
        for (String family : FAMILIES) {
            for (String name : new String[] {"SM3withSM2", "sm2_sm3", "curveSM2", "EC", family + "v1.1"}) {
                for (boolean client : new boolean[] {true, false}) {
                    EnginePair pair = pair(family);
                    SSLEngine engine = client ? pair.client : pair.server;
                    constrain(engine, new Rejecting(name));
                    assertThrows(name, SSLHandshakeException.class, engine::beginHandshake);
                }
            }
            EnginePair pair = pair(family);
            constrain(pair.client, new Rejecting(ECC_GCM));
            pair.handshake();
            assertEquals(ECC_CBC, pair.client.getSession().getCipherSuite());
        }
    }

    /** The constraints cover the encryption certificate of the peer, whatever kind of trust manager there is. */
    @Test
    public void algorithmConstraintsOfEncryptionCertificate() throws Exception {
        for (String family : FAMILIES) {
            for (boolean client : new boolean[] {true, false}) {
                for (TrustManager[] trust : new TrustManager[][] {
                        TlcpPki.trustRoot(), TestPki.plainTrustManagers(TlcpPki.trustRoot())}) {
                    EnginePair pair = pair(
                        TestPki.hitlsContext(family, TestPki.keyManagers(TlcpPki.client().both()), trust),
                        TestPki.hitlsContext(family, TestPki.keyManagers(TlcpPki.server().both()), trust));
                    setSuites(pair, ECDHE_GCM);
                    final Key encryption =
                        (client ? TlcpPki.server() : TlcpPki.client()).encryption.leaf().getPublicKey();
                    constrain(client ? pair.client : pair.server, new Rejecting("nothing") {
                        @Override
                        public boolean permits(Set<CryptoPrimitive> primitives, Key key) {
                            return !encryption.equals(key);
                        }
                    });
                    SSLException failure = pair.handshakeExpectingFailure();
                    assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
                }
            }
        }
    }

    /** A resumed session has to satisfy the constraints of the new connection, both chains of it. */
    @Test
    public void algorithmConstraintsOfResumedSession() throws Exception {
        for (String family : FAMILIES) {
            SSLContext client = TlcpPki.context(family, TlcpPki.client().both());
            SSLContext server = TlcpPki.context(family, TlcpPki.server().both());
            for (int i = 0; i < 3; i++) {
                EnginePair pair = pair(client, server);
                setSuites(pair, ECDHE_GCM);
                final X509Certificate encryption = TlcpPki.server().encryption.leaf();
                final boolean reject = i == 2;
                AlgorithmConstraints constraints = new Rejecting("nothing") {
                    @Override
                    public boolean permits(Set<CryptoPrimitive> primitives, Key key) {
                        return !reject || !key.equals(encryption.getPublicKey());
                    }
                };
                constrain(pair.client, constraints);
                if (reject) {
                    assertTrue(hasCause(pair.handshakeExpectingFailure(), CertificateException.class));
                } else {
                    pair.handshake();
                }
            }
        }
    }

    @Test
    public void disabledAlgorithms() throws Exception {
        String[] none = {"SM2", "SM3", "SM4", "curveSM2", "sm2p256v1", "EC", "SM3withSM2", "sm2_sm3", "TLS_*_SM4_*",
            "NoPadding", "EC keySize < 384"};
        for (String family : FAMILIES) {
            for (String entry : none) {
                withDisabled(entry, () -> assertThrows(entry, SSLException.class,
                    () -> pair(TlcpPki.context(family), TlcpPki.context(family, TlcpPki.server().both())).handshake()));
            }
            withDisabled(family + "v1.1", () -> {
                assertEquals(0, TlcpPki.context(family).createSSLEngine().getEnabledProtocols().length);
                assertThrows(SSLException.class, () -> pair(family).handshake());
            });
            String[][] suites = {
                {"GCM", ECC_CBC, ECDHE_CBC},
                {"SM4_CBC", ECC_GCM, ECDHE_GCM},
                {"HmacSM3"},
                {"ECC", ECDHE_GCM, ECDHE_CBC},
                {"ECDHE", ECC_GCM, ECC_CBC},
                {"TLS_ECC_*", ECDHE_GCM, ECDHE_CBC},
                {ECC_GCM, ECC_CBC, ECDHE_GCM, ECDHE_CBC},
                // A static key exchange of TLS, which newer JDKs rule out by default.
                {"ECDH", ECC_GCM, ECC_CBC, ECDHE_GCM, ECDHE_CBC},
                {"RSA", ECC_GCM, ECC_CBC, ECDHE_GCM, ECDHE_CBC},
            };
            for (String[] row : suites) {
                withDisabled(row[0], () -> assertArrayEquals(row[0], Arrays.copyOfRange(row, 1, row.length),
                    TlcpPki.context(family).createSSLEngine().getSupportedCipherSuites()));
            }
        }
    }

    private interface Action {
        void run() throws Exception;
    }

    private static void withDisabled(String property, Action action) throws Exception {
        DisabledAlgorithms.Parsed before = DisabledAlgorithms.currentParsed();
        DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(property));
        try {
            action.run();
        } finally {
            DisabledAlgorithms.parsedForTest(before);
        }
    }

    // ---- settings ----------------------------------------------------------------------------

    @Test
    public void settings() throws Exception {
        for (String family : FAMILIES) {
            String[] protocol = {family + "v1.1"};
            for (String name : new String[] {family, family + "v1.1"}) {
                SSLContext context = TlcpPki.context(name);
                assertArrayEquals(protocol, context.getDefaultSSLParameters().getProtocols());
                assertArrayEquals(protocol, context.getSupportedSSLParameters().getProtocols());
                assertArrayEquals(new String[] {ECC_GCM, ECC_CBC}, context.getDefaultSSLParameters().getCipherSuites());
                SSLEngine engine = context.createSSLEngine();
                assertArrayEquals(protocol, engine.getEnabledProtocols());
                assertArrayEquals(protocol, engine.getSupportedProtocols());
                engine.setEnabledProtocols(protocol);
                for (String other : new String[] {"TLSv1.2", "DTLSv1.2", "TLCP", family.equals("TLCP")
                        ? "DTLCPv1.1" : "TLCPv1.1"}) {
                    assertThrows(other, IllegalArgumentException.class,
                        () -> engine.setEnabledProtocols(new String[] {other}));
                }
                assertThrows(IllegalArgumentException.class, () -> engine.setEnabledCipherSuites(
                    new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}));
                assertEquals(Collections.singletonList("SM3withSM2"), peerAlgorithms(context));
            }
        }
        // The other families know nothing of the suites.
        for (String family : new String[] {"TLS", "DTLS"}) {
            SSLEngine engine = TestPki.hitlsContext(family, null, TestPki.trustRoot()).createSSLEngine();
            for (String suite : engine.getSupportedCipherSuites()) {
                assertFalse(suite, suite.contains("SM4"));
            }
            assertThrows(IllegalArgumentException.class, () -> engine.setEnabledCipherSuites(new String[] {ECC_GCM}));
            assertThrows(IllegalArgumentException.class, () -> engine.setEnabledProtocols(new String[] {"TLCPv1.1"}));
        }
    }

    private static List<String> peerAlgorithms(SSLContext context) throws SSLException {
        SSLEngine engine = context.createSSLEngine("localhost", 1);
        engine.setUseClientMode(true);
        engine.beginHandshake();
        return Arrays.asList(((HiTlsSession) engine.getHandshakeSession()).getPeerSupportedSignatureAlgorithms());
    }

    /** jdk.tls.namedGroups is about the choice TLS has. TLCP has none. */
    @Test
    public void namedGroupsPropertyDoesNotApply() throws Exception {
        String before = System.getProperty(HiTlsNamedGroup.PROPERTY);
        System.setProperty(HiTlsNamedGroup.PROPERTY, "x25519");
        try {
            for (String family : FAMILIES) {
                EnginePair pair = mutual(family, ECDHE_GCM);
                pair.handshake();
                assertRoundTrip(pair, 10);
            }
        } finally {
            if (before == null) {
                System.clearProperty(HiTlsNamedGroup.PROPERTY);
            } else {
                System.setProperty(HiTlsNamedGroup.PROPERTY, before);
            }
        }
    }
}
