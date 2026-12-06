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

import java.nio.ByteBuffer;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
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

    private static final int HANDSHAKE = 22;
    private static final int CLIENT_HELLO = 1;
    private static final int SERVER_HELLO = 2;
    private static final int KEY_SHARE = 51;
    private static final int X25519_MLKEM768 = 4588;
    /** The random of a ServerHello that is a HelloRetryRequest starts like this (RFC 8446, 4.1.3). */
    private static final byte[] RETRY_PREFIX = {(byte) 0xcf, 0x21, (byte) 0xad, 0x74, (byte) 0xe5, (byte) 0x9a};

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
        List<String> remote = Arrays.asList(session.getPeerSupportedSignatureAlgorithms());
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

    private static int u16(byte[] data, int at) {
        return ((data[at] & 0xff) << 8) | (data[at + 1] & 0xff);
    }

    /** The groups of the key_share extension of a ClientHello or ServerHello body. */
    private static List<Integer> keyShareGroups(byte[] body, boolean server, boolean datagram) {
        int at = 2 + 32;
        at += 1 + (body[at] & 0xff);
        if (server) {
            at += 3;
        } else {
            if (datagram) {
                at += 1 + (body[at] & 0xff);
            }
            at += 2 + u16(body, at);
            at += 1 + (body[at] & 0xff);
        }
        List<Integer> groups = new ArrayList<>();
        int end = at + 2 + u16(body, at);
        at += 2;
        while (at + 4 <= end) {
            int type = u16(body, at);
            int length = u16(body, at + 2);
            int data = at + 4;
            if (type == KEY_SHARE && server) {
                groups.add(u16(body, data));
            } else if (type == KEY_SHARE) {
                for (int i = data + 2; i + 4 <= data + length; i += 4 + u16(body, i + 2)) {
                    groups.add(u16(body, i));
                }
            }
            at = data + length;
        }
        return groups;
    }

    private static byte[] pending(EnginePair.Pipe pipe) {
        ByteBuffer view = pipe.next();
        byte[] copy = new byte[view.remaining()];
        view.duplicate().get(copy);
        pipe.done(view);
        return copy;
    }

    /** First flights of a TLS 1.3 handshake: the groups the client sends shares for, then the group chosen. */
    private static List<List<Integer>> tlsKeyShares() throws SSLException {
        EnginePair pair = pair(TLS13, context(TLS13), context(TLS13, TestPki.server(TestPki.EC)));
        pair.client.beginHandshake();
        pair.server.beginHandshake();
        pair.advance(pair.client);
        byte[] hello = pending(pair.toServer);
        assertEquals(HANDSHAKE, hello[0]);
        assertEquals(CLIENT_HELLO, hello[5]);
        for (int i = 0; i < 20 && pair.server.getHandshakeStatus() != HandshakeStatus.NEED_WRAP; i++) {
            pair.advance(pair.server);
        }
        pair.advance(pair.server);
        byte[] answer = pending(pair.toClient);
        assertEquals(HANDSHAKE, answer[0]);
        assertEquals(SERVER_HELLO, answer[5]);
        List<List<Integer>> shares = new ArrayList<>();
        shares.add(keyShareGroups(Arrays.copyOfRange(hello, 9, 5 + u16(hello, 3)), false, false));
        shares.add(keyShareGroups(Arrays.copyOfRange(answer, 9, 5 + u16(answer, 3)), true, false));
        return shares;
    }

    /** The group of the ServerHello of a complete DTLS 1.3 handshake, which follows the cookie exchange. */
    private static int dtlsSelectedGroup() throws SSLException {
        EnginePair pair = pair(DTLS13, context(DTLS13), context(DTLS13, TestPki.server(TestPki.EC)));
        List<byte[]> fromServer = new ArrayList<>();
        pair.toClient.setFilter((index, packet) -> {
            fromServer.add(packet.clone());
            return true;
        });
        pair.handshake();
        assertEquals(DTLS13, pair.client.getSession().getProtocol());
        int group = -1;
        for (byte[] packet : fromServer) {
            // Record header 13 bytes, handshake header 12 bytes; the ServerHello opens its datagram.
            if (packet.length > 25 + 34 && packet[0] == HANDSHAKE && u16(packet, 3) == 0
                    && packet[13] == SERVER_HELLO) {
                byte[] body = Arrays.copyOfRange(packet, 25, 13 + u16(packet, 11));
                boolean retry = Arrays.equals(RETRY_PREFIX, Arrays.copyOfRange(body, 2, 2 + RETRY_PREFIX.length));
                List<Integer> groups = keyShareGroups(body, true, true);
                if (!retry && !groups.isEmpty()) {
                    group = groups.get(0);
                }
            }
        }
        return group;
    }

    /**
     * The key shares come from the defaults of openHiTLS. Where they include X25519MLKEM768, two
     * endpoints of this provider agree on it, in TLS 1.3 and in DTLS 1.3.
     */
    @Test
    public void hybridGroupIsNegotiated() throws Exception {
        List<List<Integer>> shares = tlsKeyShares();
        assumeTrue("openHiTLS sends no X25519MLKEM768 key share: " + shares.get(0),
            shares.get(0).contains(X25519_MLKEM768));
        assertEquals("TLS 1.3", Arrays.asList(X25519_MLKEM768), shares.get(1));
        assertEquals("DTLS 1.3", X25519_MLKEM768, dtlsSelectedGroup());
    }
}
