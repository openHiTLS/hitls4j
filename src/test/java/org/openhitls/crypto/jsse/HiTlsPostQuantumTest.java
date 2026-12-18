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
import static org.junit.Assume.assumeTrue;

import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

/**
 * The post-quantum parts of TLS 1.3 and DTLS 1.3: the hybrid key exchange group X25519MLKEM768 and
 * ML-DSA certificates. The ML-DSA tests need a runtime whose JCA has ML-DSA and are skipped elsewhere.
 */
public class HiTlsPostQuantumTest extends BaseTest {
    private static final String TLS13 = "TLSv1.3";
    private static final String TLS12 = "TLSv1.2";
    private static final String DTLS13 = "DTLSv1.3";
    private static final String DTLS12 = "DTLSv1.2";
    private static final String JDK = "SunJSSE";
    private static final String[] PARAMETER_SETS = {TestPki.ML_DSA_44, TestPki.ML_DSA_65, TestPki.ML_DSA_87};

    private static final String HYBRID_GROUP = "X25519MLKEM768";

    private static boolean datagram(String protocol) {
        return protocol.startsWith("DTLS");
    }

    private static SSLContext context(String protocol, TestPki.Identity... identities) {
        KeyManager[] keyManagers = identities.length == 0 ? null : TestPki.keyManagers(identities);
        return TestPki.hitlsContext(datagram(protocol) ? "DTLS" : "TLS", keyManagers, TestPki.trustRoot());
    }

    private static EnginePair pair(String protocol, SSLContext client, SSLContext server) {
        EnginePair pair = datagram(protocol) ? EnginePair.dtls(client, server) : EnginePair.tls(client, server);
        pair.client.setEnabledProtocols(new String[] {protocol});
        return pair;
    }

    private static void assertRoundTrip(String message, EnginePair pair) throws SSLException {
        byte[] data = new byte[300];
        Arrays.fill(data, (byte) 0x5a);
        assertArrayEquals(message, data, pair.transfer(pair.client, data));
        assertArrayEquals(message, data, pair.transfer(pair.server, data));
    }

    private static X509Certificate peer(SSLSession session) throws SSLException {
        return (X509Certificate) session.getPeerCertificates()[0];
    }

    // ---- ML-DSA certificates -----------------------------------------------------------------

    @Test
    public void mlDsaServerCertificates() throws Exception {
        assumeTrue("the runtime has no ML-DSA", TestPki.hasMlDsa());
        for (String parameterSet : PARAMETER_SETS) {
            for (String protocol : new String[] {TLS13, DTLS13}) {
                String label = protocol + " with " + parameterSet;
                EnginePair pair = pair(protocol, context(protocol), context(protocol, TestPki.server(parameterSet)));
                pair.handshake();
                SSLSession session = pair.client.getSession();
                assertEquals(label, protocol, session.getProtocol());
                assertEquals(label, "ML-DSA", peer(session).getPublicKey().getAlgorithm());
                assertEquals(label, parameterSet, peer(session).getSigAlgName());
                assertRoundTrip(label, pair);
            }
        }
    }

    @Test
    public void mlDsaClientAuthentication() throws Exception {
        assumeTrue("the runtime has no ML-DSA", TestPki.hasMlDsa());
        for (String protocol : new String[] {TLS13, DTLS13}) {
            EnginePair pair = pair(protocol, context(protocol, TestPki.client(TestPki.ML_DSA_44)),
                context(protocol, TestPki.server(TestPki.ML_DSA_65)));
            pair.server.setNeedClientAuth(true);
            pair.handshake();
            assertEquals(protocol, protocol, pair.server.getSession().getProtocol());
            X509Certificate client = peer(pair.server.getSession());
            assertEquals(protocol, "ML-DSA", client.getPublicKey().getAlgorithm());
            assertEquals(protocol, TestPki.client(TestPki.ML_DSA_44).chain[0], client);
            assertRoundTrip(protocol, pair);
        }
    }

    /** The trust manager of the JDK checks certificates against these names. */
    @Test
    public void sessionNamesMlDsaSignatureAlgorithms() throws Exception {
        EnginePair pair = pair(TLS13, context(TLS13), context(TLS13, TestPki.server(TestPki.EC)));
        pair.handshake();
        ExtendedSSLSession session = (ExtendedSSLSession) pair.client.getSession();
        List<String> local = Arrays.asList(session.getLocalSupportedSignatureAlgorithms());
        assertEquals(0, session.getPeerSupportedSignatureAlgorithms().length);
        ExtendedSSLSession server = (ExtendedSSLSession) pair.server.getSession();
        List<String> remote = Arrays.asList(server.getPeerSupportedSignatureAlgorithms());
        for (String parameterSet : PARAMETER_SETS) {
            assertTrue(parameterSet + " in " + local, local.contains(parameterSet));
            assertTrue(parameterSet + " in " + remote, remote.contains(parameterSet));
        }
    }

    /** ML-DSA has signature schemes for TLS 1.3 and DTLS 1.3 only. */
    @Test
    public void mlDsaCertificateNeedsVersion13() throws Exception {
        assumeTrue("the runtime has no ML-DSA", TestPki.hasMlDsa());
        for (String protocol : new String[] {TLS12, DTLS12}) {
            EnginePair pair = pair(protocol, context(protocol), context(protocol, TestPki.server(TestPki.ML_DSA_65)));
            assertNotNull(protocol, pair.handshakeExpectingFailure());
        }
    }

    /** A server with both kinds of certificate uses ML-DSA only where the client can verify it. */
    @Test
    public void serverWithEcAndMlDsaCertificates() throws Exception {
        assumeTrue("the runtime has no ML-DSA", TestPki.hasMlDsa());
        TestPki.Identity[] identities = {TestPki.server(TestPki.EC), TestPki.server(TestPki.ML_DSA_65)};
        String[][] expected = {{TLS13, "ML-DSA"}, {DTLS13, "ML-DSA"}, {TLS12, "EC"}, {DTLS12, "EC"}};
        for (String[] row : expected) {
            EnginePair pair = pair(row[0], context(row[0]), context(row[0], identities));
            pair.handshake();
            assertEquals(row[0], row[0], pair.client.getSession().getProtocol());
            assertEquals(row[0], row[1], peer(pair.client.getSession()).getPublicKey().getAlgorithm());
            assertRoundTrip(row[0], pair);
        }
        // SunJSSE does not offer the ML-DSA signature schemes.
        SSLContext jdkClient = TestPki.context("TLS", JDK, null, TestPki.trustRoot());
        EnginePair pair = pair(TLS13, jdkClient, context(TLS13, identities));
        pair.handshake();
        assertEquals("EC", peer(pair.client.getSession()).getPublicKey().getAlgorithm());
        assertRoundTrip("SunJSSE client", pair);
    }

    // ---- hybrid key exchange -----------------------------------------------------------------

    /**
     * With the default groups a client sends key shares for X25519MLKEM768 and x25519, and two
     * endpoints of this provider agree on the hybrid group, in TLS 1.3 and in DTLS 1.3.
     */
    @Test
    public void hybridGroupIsNegotiated() throws Exception {
        for (String protocol : new String[] {TLS13, DTLS13}) {
            assumeTrue("openHiTLS has no " + HYBRID_GROUP,
                Arrays.asList(HiTlsNamedGroup.supportedNames(datagram(protocol))).contains(HYBRID_GROUP));
            EnginePair pair = pair(protocol, context(protocol), context(protocol, TestPki.server(TestPki.EC)));
            HelloTrace trace = HelloTrace.attach(pair);
            pair.handshake();
            trace.read();
            assertEquals(protocol, protocol, pair.client.getSession().getProtocol());
            assertEquals(protocol, Arrays.asList(HYBRID_GROUP, "x25519"), trace.clientHellos.get(0).keyShares);
            assertEquals(protocol, HYBRID_GROUP, trace.group());
            assertRoundTrip(protocol, pair);
        }
    }
}
