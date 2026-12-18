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
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import java.nio.ByteBuffer;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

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
import javax.net.ssl.SSLSession;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

/** DTLS 1.3 and DTLS 1.2 through {@link SSLEngine}, both ends on openHiTLS. */
public class HiTlsDtlsEngineTest extends BaseTest {
    private static final String DTLS13 = "DTLSv1.3";
    private static final String DTLS12 = "DTLSv1.2";

    private static SSLContext serverContext(TestPki.Identity... identities) {
        return TestPki.hitlsContext("DTLS", TestPki.keyManagers(identities), TestPki.trustRoot());
    }

    private static SSLContext clientContext(TestPki.Identity... identities) {
        KeyManager[] keyManagers = identities.length == 0 ? null : TestPki.keyManagers(identities);
        return TestPki.hitlsContext("DTLS", keyManagers, TestPki.trustRoot());
    }

    private static EnginePair pair(String protocol) {
        EnginePair pair = EnginePair.dtls(clientContext(), serverContext(TestPki.server(TestPki.EC)));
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

    private static void setMaximumPacketSize(SSLEngine engine, int size) {
        SSLParameters parameters = engine.getSSLParameters();
        PlatformApi.setMaximumPacketSize(parameters, size);
        engine.setSSLParameters(parameters);
    }

    /** {@code SSLParameters.setMaximumPacketSize} came with Java 9. */
    private static boolean hasPacketSizeApi() {
        SSLParameters parameters = new SSLParameters();
        PlatformApi.setMaximumPacketSize(parameters, 1);
        return PlatformApi.getMaximumPacketSize(parameters) == 1;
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
    public void dtls13Handshake() throws Exception {
        EnginePair pair = pair(null);
        assertArrayEquals(new String[] {DTLS13, DTLS12}, pair.client.getSupportedProtocols());
        assertArrayEquals(new String[] {DTLS13, DTLS12}, pair.client.getEnabledProtocols());
        pair.handshake();
        SSLSession clientSession = pair.client.getSession();
        assertEquals(DTLS13, clientSession.getProtocol());
        assertEquals(DTLS13, pair.server.getSession().getProtocol());
        assertEquals("TLS_AES_256_GCM_SHA384", clientSession.getCipherSuite());
        assertEquals("TLS_AES_256_GCM_SHA384", pair.server.getSession().getCipherSuite());
        assertArrayEquals(TestPki.server(TestPki.EC).chain, clientSession.getPeerCertificates());
        assertArrayEquals(TestPki.server(TestPki.EC).chain, pair.server.getSession().getLocalCertificates());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.client.getHandshakeStatus());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.server.getHandshakeStatus());
        assertRoundTrip(pair, 1);
        assertRoundTrip(pair, 1000);
        pair.close(pair.client);
        assertTrue(pair.client.isInboundDone() && pair.client.isOutboundDone());
        assertTrue(pair.server.isInboundDone() && pair.server.isOutboundDone());
    }

    @Test
    public void dtls12Handshake() throws Exception {
        EnginePair pair = pair(DTLS12);
        pair.handshake();
        assertEquals(DTLS12, pair.client.getSession().getProtocol());
        assertEquals(DTLS12, pair.server.getSession().getProtocol());
        assertEquals("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", pair.client.getSession().getCipherSuite());
        assertArrayEquals(TestPki.server(TestPki.EC).chain, pair.client.getSession().getPeerCertificates());
        assertRoundTrip(pair, 1);
        assertRoundTrip(pair, 1000);
        pair.close(pair.server);
        assertTrue(pair.client.isInboundDone() && pair.client.isOutboundDone());
        assertTrue(pair.server.isInboundDone() && pair.server.isOutboundDone());
    }

    /**
     * A DTLS server answers the first ClientHello with a HelloVerifyRequest. RFC 6347, 4.2.1 wants
     * DTLS 1.0 as its version. A server that also has DTLS 1.3 enabled sends the record under DTLS
     * 1.2, which openHiTLS does, but keeps DTLS 1.0 in server_version. OpenSSL drops the record and
     * NSS rejects the message when the record header or server_version carry a version that is not a
     * DTLS version.
     */
    @Test
    public void helloVerifyRequestCarriesDtlsVersion() throws Exception {
        EnginePair pair = pair(DTLS12);
        List<byte[]> fromServer = new ArrayList<>();
        pair.toClient.setFilter((index, packet) -> {
            fromServer.add(packet.clone());
            return true;
        });
        pair.handshake();
        assertEquals(DTLS12, pair.client.getSession().getProtocol());
        byte[] first = fromServer.get(0);
        assertEquals("content type handshake", 22, first[0]);
        assertEquals("record version", 0xfefd, ((first[1] & 0xff) << 8) | (first[2] & 0xff));
        assertEquals("epoch", 0, ((first[3] & 0xff) << 8) | (first[4] & 0xff));
        assertEquals("hello_verify_request", 3, first[13]);
        assertEquals("server_version", 0xfeff, ((first[25] & 0xff) << 8) | (first[26] & 0xff));
        for (byte[] packet : fromServer) {
            // Later records carry the negotiated version.
            assertEquals("version major of " + Arrays.toString(Arrays.copyOf(packet, 13)), 0xfe, packet[1] & 0xff);
        }
    }

    @Test
    public void serverLimitedToDtls12() throws Exception {
        EnginePair pair = pair(null);
        pair.server.setEnabledProtocols(new String[] {DTLS12});
        pair.handshake();
        assertEquals(DTLS12, pair.client.getSession().getProtocol());
        assertEquals(DTLS12, pair.server.getSession().getProtocol());
        assertRoundTrip(pair, 100);
    }

    @Test
    public void dtls12ContextDoesNotEnableDtls13() throws Exception {
        SSLContext clientContext = TestPki.hitlsContext(DTLS12, null, TestPki.trustRoot());
        EnginePair pair = EnginePair.dtls(clientContext, serverContext(TestPki.server(TestPki.EC)));
        assertArrayEquals(new String[] {DTLS12}, pair.client.getEnabledProtocols());
        pair.handshake();
        assertEquals(DTLS12, pair.server.getSession().getProtocol());

        SSLContext dtls13 = TestPki.hitlsContext(DTLS13, null, TestPki.trustRoot());
        assertArrayEquals(new String[] {DTLS13, DTLS12}, dtls13.createSSLEngine().getEnabledProtocols());
    }

    @Test
    public void tlsProtocolNamesAreRejected() throws Exception {
        SSLEngine engine = clientContext().createSSLEngine();
        try {
            engine.setEnabledProtocols(new String[] {"TLSv1.3"});
            fail("not a DTLS protocol");
        } catch (IllegalArgumentException e) {
            // expected
        }
    }

    @Test
    public void socketsAreNotAvailable() throws Exception {
        try {
            clientContext().getSocketFactory();
            fail("DTLS has no socket API");
        } catch (UnsupportedOperationException e) {
            // expected
        }
        try {
            clientContext().getServerSocketFactory();
            fail("DTLS has no socket API");
        } catch (UnsupportedOperationException e) {
            // expected
        }
    }

    @Test
    public void everySupportedCipherSuite() throws Exception {
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC), TestPki.server(TestPki.RSA));
        SSLContext clientContext = clientContext();
        StringBuilder failures = new StringBuilder();
        for (String suite : serverContext.getSupportedSSLParameters().getCipherSuites()) {
            try {
                EnginePair pair = EnginePair.dtls(clientContext, serverContext);
                pair.client.setEnabledCipherSuites(new String[] {suite});
                pair.server.setEnabledCipherSuites(new String[] {suite});
                pair.handshake();
                assertEquals(suite, pair.client.getSession().getCipherSuite());
                assertEquals(suite, pair.server.getSession().getCipherSuite());
                assertEquals(suite.contains("_WITH_") ? DTLS12 : DTLS13, pair.client.getSession().getProtocol());
                for (int length : new int[] {1, 16, 17, 1000, 5000}) {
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
    public void clientAuthentication() throws Exception {
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            TestPki.Identity clientIdentity = TestPki.client(TestPki.RSA);
            EnginePair pair = EnginePair.dtls(clientContext(clientIdentity),
                serverContext(TestPki.server(TestPki.RSA)));
            pair.client.setEnabledProtocols(new String[] {protocol});
            pair.server.setNeedClientAuth(true);
            pair.handshake();
            assertEquals(protocol, pair.server.getSession().getProtocol());
            assertArrayEquals(clientIdentity.chain, pair.server.getSession().getPeerCertificates());
            assertArrayEquals(clientIdentity.chain, pair.client.getSession().getLocalCertificates());
            assertRoundTrip(pair, 100);

            EnginePair missing = pair(protocol);
            missing.server.setNeedClientAuth(true);
            SSLException failure = missing.handshakeExpectingFailure();
            assertTrue(protocol + ": " + failure, failure instanceof SSLHandshakeException);
        }
    }

    @Test
    public void untrustedServerIsRejected() throws Exception {
        SSLContext clientContext = TestPki.hitlsContext("DTLS", null,
            TestPki.trustManagers(TestPki.otherRoot().certificate));
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            EnginePair pair = EnginePair.dtls(clientContext, serverContext(TestPki.server(TestPki.EC)));
            pair.client.setEnabledProtocols(new String[] {protocol});
            SSLException failure = pair.handshakeExpectingFailure();
            assertTrue(failure.toString(), hasCause(failure, CertificateException.class));
            SSLException atServer = pair.deliverAlert(pair.client);
            assertTrue(atServer.getMessage(), atServer.getMessage().contains("unknown_ca"));
        }
    }

    @Test
    public void sessionResumption() throws Exception {
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("DTLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.RSA));

            EnginePair first = EnginePair.dtls(clientContext, serverContext);
            first.client.setEnabledProtocols(new String[] {protocol});
            first.handshake();
            assertEquals(1, trust.serverChecks.get());
            long fullHandshakeBytes = first.toClient.bytes;
            first.close(first.client);

            EnginePair second = EnginePair.dtls(clientContext, serverContext);
            second.client.setEnabledProtocols(new String[] {protocol});
            second.handshake();
            assertEquals(protocol + ": the trust manager is not asked again", 1, trust.serverChecks.get());
            assertTrue(protocol + ": resumed " + second.toClient.bytes + " vs full " + fullHandshakeBytes,
                second.toClient.bytes < fullHandshakeBytes / 2);
            assertEquals(protocol, second.client.getSession().getProtocol());
            assertArrayEquals(TestPki.server(TestPki.RSA).chain, second.client.getSession().getPeerCertificates());
            assertRoundTrip(second, 100);
        }
    }

    @Test
    public void sessionResumptionWithServerName() throws Exception {
        String name = "dtls.test.hitls4j.example";
        // Protocol of the client, protocol of the server (null for its defaults), and whether the
        // session can be resumed. A server that would also do DTLS 1.3 does not acknowledge the name
        // in a DTLS 1.2 handshake; see HiTlsEngineTest.resumptionKeepsTheServerName.
        Object[][] scenarios = {
            {DTLS13, null, true},
            {DTLS12, DTLS12, true},
            {DTLS12, null, false},
        };
        for (Object[] scenario : scenarios) {
            boolean resumable = (Boolean) scenario[2];
            TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
            SSLContext clientContext = TestPki.hitlsContext("DTLS", null, trust.asArray());
            SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));
            for (int connection = 0; connection < 3; connection++) {
                String label = "client " + scenario[0] + ", server " + scenario[1] + ", connection " + connection;
                EnginePair pair = EnginePair.dtls(clientContext, serverContext);
                pair.client.setEnabledProtocols(new String[] {(String) scenario[0]});
                if (scenario[1] != null) {
                    pair.server.setEnabledProtocols(new String[] {(String) scenario[1]});
                }
                TestPki.RecordingSniMatcher matcher = new TestPki.RecordingSniMatcher();
                SSLParameters serverParameters = pair.server.getSSLParameters();
                serverParameters.setSNIMatchers(Collections.<SNIMatcher>singletonList(matcher));
                pair.server.setSSLParameters(serverParameters);
                SSLParameters clientParameters = pair.client.getSSLParameters();
                clientParameters.setServerNames(Collections.<SNIServerName>singletonList(new SNIHostName(name)));
                pair.client.setSSLParameters(clientParameters);
                pair.handshake();
                assertEquals(label, resumable ? 1 : connection + 1, trust.serverChecks.get());
                assertEquals(label, name, matcher.seen);
                assertRoundTrip(pair, 100);
                pair.close(pair.client);
            }
        }
    }

    // ---- datagram properties -----------------------------------------------------------------

    @Test
    public void maximumPacketSizeIsRespected() throws Exception {
        assumeTrue("SSLParameters has no maximumPacketSize on this runtime", hasPacketSizeApi());
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            for (int limit : new int[] {300, 600, 1200}) {
                EnginePair pair = EnginePair.dtls(clientContext(TestPki.client(TestPki.RSA)),
                    serverContext(TestPki.server(TestPki.RSA)));
                pair.client.setEnabledProtocols(new String[] {protocol});
                pair.server.setNeedClientAuth(true);
                setMaximumPacketSize(pair.client, limit);
                setMaximumPacketSize(pair.server, limit);
                assertEquals(limit, PlatformApi.getMaximumPacketSize(pair.client.getSSLParameters()));
                final List<Integer> sizes = new ArrayList<>();
                EnginePair.Filter recorder = (index, datagram) -> {
                    sizes.add(datagram.length);
                    return true;
                };
                pair.toServer.setFilter(recorder);
                pair.toClient.setFilter(recorder);
                pair.handshake();
                assertEquals(protocol, pair.client.getSession().getProtocol());
                assertRoundTrip(pair, 5000);
                int largest = 0;
                for (int size : sizes) {
                    largest = Math.max(largest, size);
                }
                assertTrue(protocol + ", limit " + limit + ": largest datagram " + largest, largest <= limit);
                // The certificate chains do not fit into one datagram of this size.
                assertTrue(protocol + ", limit " + limit + ": " + sizes.size() + " datagrams", sizes.size() > 8);
                assertTrue(protocol + ", limit " + limit + ": largest datagram " + largest, largest > limit / 2);
            }
        }
    }

    @Test
    public void wrapNeedsRoomForAWholeDatagram() throws Exception {
        EnginePair pair = pair(null);
        pair.client.beginHandshake();
        assertEquals(HandshakeStatus.NEED_WRAP, pair.client.getHandshakeStatus());
        SSLEngineResult result = pair.client.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(20));
        assertEquals(Status.BUFFER_OVERFLOW, result.getStatus());
        assertEquals(0, result.bytesProduced());
        assertEquals(HandshakeStatus.NEED_WRAP, pair.client.getHandshakeStatus());
        ByteBuffer net = ByteBuffer.allocate(pair.client.getSession().getPacketBufferSize());
        result = pair.client.wrap(ByteBuffer.allocate(0), net);
        assertEquals(Status.OK, result.getStatus());
        assertTrue(result.bytesProduced() > 0);
        // Nothing is retransmitted before the timer of the stack has expired.
        assertEquals(HandshakeStatus.NEED_UNWRAP, result.getHandshakeStatus());
        result = pair.client.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(1 << 15));
        assertEquals(Status.OK, result.getStatus());
        assertEquals(0, result.bytesProduced());
    }

    @Test
    public void applicationDataIsSplitIntoDatagrams() throws Exception {
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            EnginePair pair = pair(protocol);
            // Without the API of Java 9 the limit stays at the default.
            int limit = SSLParametersImpl.DEFAULT_MAXIMUM_PACKET_SIZE;
            if (hasPacketSizeApi()) {
                limit = 500;
                setMaximumPacketSize(pair.client, limit);
            }
            pair.handshake();
            int before = pair.toServer.datagramsSent();
            byte[] data = random(4000, 9);
            assertArrayEquals(data, pair.transfer(pair.client, data));
            int datagrams = pair.toServer.datagramsSent() - before;
            assertTrue(protocol + ", limit " + limit + ": " + datagrams + " datagrams",
                datagrams > data.length / limit);
        }
    }

    private static void disableRetransmissions(SSLEngine engine) {
        assumeTrue(hasPacketSizeApi());
        SSLParameters params = engine.getSSLParameters();
        assertTrue(PlatformApi.getEnableRetransmissions(params));
        PlatformApi.setEnableRetransmissions(params, false);
        engine.setSSLParameters(params);
        assertFalse(PlatformApi.getEnableRetransmissions(engine.getSSLParameters()));
    }

    @Test
    public void disablingRetransmissionsStopsTheHandshakeTimer() throws Exception {
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            EnginePair pair = pair(protocol);
            disableRetransmissions(pair.client);
            pair.client.beginHandshake();
            pair.flush(pair.client);
            assertEquals(HandshakeStatus.NEED_UNWRAP, pair.client.getHandshakeStatus());
            Thread.sleep(1350);
            assertEquals(protocol, 0, pair.wrap(pair.client, ByteBuffer.allocate(0)).bytesProduced());
            pair.handshake();
            assertRoundTrip(pair, 100);
        }
    }

    @Test
    public void disabledRetransmissionsDoNotRepeatCookieOrLastFlight() throws Exception {
        EnginePair pair = pair(DTLS12);
        disableRetransmissions(pair.server);
        List<byte[]> packets = new ArrayList<>();
        pair.toServer.captureTo(packets);
        pair.client.beginHandshake();
        pair.server.beginHandshake();
        pair.flush(pair.client);
        pair.unwrap(pair.server);
        pair.flush(pair.server);
        assertEquals(1, pair.toClient.datagramsSent());
        pair.toServer.putFirst(packets.get(0));
        pair.unwrap(pair.server);
        assertEquals(HandshakeStatus.NEED_UNWRAP, pair.server.getHandshakeStatus());
        pair.handshake();
        pair.toServer.putFirst(packets.get(packets.size() - 1));
        pair.unwrap(pair.server);
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.server.getHandshakeStatus());
        assertRoundTrip(pair, 100);
    }

    @Test
    public void lostHandshakeDatagramsAreRetransmitted() throws Exception {
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            // The first datagram of the client is the ClientHello.
            EnginePair first = pair(protocol);
            first.toServer.setFilter((index, datagram) -> index != 0);
            first.handshake();
            assertEquals(protocol, first.client.getSession().getProtocol());
            assertRoundTrip(first, 100);

            // Something from the middle of the server's answer.
            EnginePair middle = pair(protocol);
            middle.toClient.setFilter((index, datagram) -> index != 1);
            middle.handshake();
            assertEquals(protocol, middle.server.getSession().getProtocol());
            assertRoundTrip(middle, 100);

            // Second datagram of the client: its answer to the cookie request.
            EnginePair second = pair(protocol);
            second.toServer.setFilter((index, datagram) -> index != 1);
            second.handshake();
            assertRoundTrip(second, 100);
        }
    }

    /**
     * A server keeps no timer for its HelloVerifyRequest (RFC 6347, 4.2.4): the client that misses it sends
     * its ClientHello again and has to get another one, also from a server that has DTLS 1.3 enabled.
     */
    @Test
    public void lostHelloVerifyRequestIsSentAgain() throws Exception {
        for (boolean serverWithDtls13 : new boolean[] {true, false}) {
            EnginePair pair = pair(DTLS12);
            if (!serverWithDtls13) {
                pair.server.setEnabledProtocols(new String[] {DTLS12});
            }
            List<byte[]> fromServer = new ArrayList<>();
            pair.toClient.captureTo(fromServer);
            pair.toClient.setFilter((index, datagram) -> index != 0);
            pair.handshake();
            assertEquals(DTLS12, pair.client.getSession().getProtocol());
            assertEquals(DTLS12, pair.server.getSession().getProtocol());
            assertRoundTrip(pair, 100);

            int requests = 0;
            for (byte[] datagram : fromServer) {
                boolean firstEpochHandshake = datagram[0] == 22 && datagram[3] == 0 && datagram[4] == 0;
                if (firstEpochHandshake && datagram[13] == 3) {
                    requests++;
                }
            }
            // The one that was lost and one for the ClientHello the client sent again.
            assertEquals("HelloVerifyRequests of a server " + (serverWithDtls13 ? "with" : "without") + " DTLS 1.3",
                2, requests);
            assertEquals("hello_verify_request", 3, fromServer.get(1)[13]);
        }
    }

    /** True if the datagram holds the ChangeCipherSpec of a DTLS 1.2 handshake. */
    private static boolean hasChangeCipherSpec(byte[] datagram) {
        int at = 0;
        while (at + 13 <= datagram.length) {
            boolean firstEpoch = datagram[at + 3] == 0 && datagram[at + 4] == 0;
            if (datagram[at] == 20 && firstEpoch) {
                return true;
            }
            at += 13 + (((datagram[at + 11] & 0xff) << 8) | (datagram[at + 12] & 0xff));
        }
        return false;
    }

    private static int withChangeCipherSpec(List<byte[]> datagrams) {
        int count = 0;
        for (byte[] datagram : datagrams) {
            if (hasChangeCipherSpec(datagram)) {
                count++;
            }
        }
        return count;
    }

    /** Loses the first datagram that holds a ChangeCipherSpec and delivers every other one. */
    private static EnginePair.Filter firstChangeCipherSpecIsLost() {
        boolean[] lost = new boolean[1];
        return (index, datagram) -> {
            if (lost[0] || !hasChangeCipherSpec(datagram)) {
                return true;
            }
            lost[0] = true;
            return false;
        };
    }

    /**
     * Nothing acknowledges the flight that ends a DTLS 1.2 handshake. The side that sent it is done with its
     * handshake and sends the flight again when the peer repeats its own last flight (RFC 6347, 4.2.4).
     * After a full handshake that side is the server.
     */
    @Test
    public void lostLastFlightOfTheServerIsSentAgain() throws Exception {
        for (boolean serverWithDtls13 : new boolean[] {true, false}) {
            EnginePair pair = pair(DTLS12);
            if (!serverWithDtls13) {
                pair.server.setEnabledProtocols(new String[] {DTLS12});
            }
            List<byte[]> fromServer = new ArrayList<>();
            pair.toClient.captureTo(fromServer);
            pair.toClient.setFilter(firstChangeCipherSpecIsLost());
            pair.handshake();
            assertEquals(DTLS12, pair.client.getSession().getProtocol());
            assertEquals(DTLS12, pair.server.getSession().getProtocol());
            assertEquals(HandshakeStatus.NOT_HANDSHAKING, pair.server.getHandshakeStatus());
            assertRoundTrip(pair, 100);
            // The flight that was lost and the one for the Finished the client sent again.
            assertEquals("last flights of a server " + (serverWithDtls13 ? "with" : "without") + " DTLS 1.3",
                2, withChangeCipherSpec(fromServer));
        }
    }

    /** After a resumed handshake the client is the side that sent the last flight. */
    @Test
    public void lostLastFlightOfTheClientIsSentAgain() throws Exception {
        TestPki.CountingTrustManager trust = new TestPki.CountingTrustManager(TestPki.trustRoot());
        SSLContext clientContext = TestPki.hitlsContext("DTLS", null, trust.asArray());
        SSLContext serverContext = serverContext(TestPki.server(TestPki.EC));

        EnginePair first = EnginePair.dtls(clientContext, serverContext);
        first.client.setEnabledProtocols(new String[] {DTLS12});
        first.handshake();
        assertEquals(1, trust.serverChecks.get());
        first.close(first.client);

        EnginePair second = EnginePair.dtls(clientContext, serverContext);
        second.client.setEnabledProtocols(new String[] {DTLS12});
        List<byte[]> fromClient = new ArrayList<>();
        second.toServer.captureTo(fromClient);
        second.toServer.setFilter(firstChangeCipherSpecIsLost());
        second.handshake();
        assertEquals("resumed: the trust manager is not asked again", 1, trust.serverChecks.get());
        assertEquals(DTLS12, second.server.getSession().getProtocol());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, second.client.getHandshakeStatus());
        assertRoundTrip(second, 100);
        // The flight that was lost and the one for the Finished the server sent again.
        assertEquals(2, withChangeCipherSpec(fromClient));
    }

    @Test
    public void duplicatedAndReorderedApplicationData() throws Exception {
        for (String protocol : new String[] {DTLS13, DTLS12}) {
            EnginePair pair = pair(protocol);
            pair.handshake();
            byte[] one = random(100, 1);
            byte[] two = random(200, 2);
            pair.wrap(pair.client, ByteBuffer.wrap(one));
            pair.wrap(pair.client, ByteBuffer.wrap(two));
            byte[] firstDatagram = pair.toServer.pollDatagram();
            byte[] secondDatagram = pair.toServer.pollDatagram();
            assertTrue(pair.toServer.isEmpty());

            ByteBuffer app = ByteBuffer.allocate(pair.server.getSession().getApplicationBufferSize());
            // out of order
            SSLEngineResult result = pair.server.unwrap(ByteBuffer.wrap(secondDatagram), app);
            assertEquals(Status.OK, result.getStatus());
            assertEquals(secondDatagram.length, result.bytesConsumed());
            assertEquals(two.length, result.bytesProduced());
            result = pair.server.unwrap(ByteBuffer.wrap(firstDatagram), app);
            assertEquals(one.length, result.bytesProduced());
            // replayed: dropped without an error
            result = pair.server.unwrap(ByteBuffer.wrap(secondDatagram), app);
            assertEquals(Status.OK, result.getStatus());
            assertEquals(secondDatagram.length, result.bytesConsumed());
            assertEquals(0, result.bytesProduced());
            // damaged: dropped without an error, the association survives
            byte[] damaged = firstDatagram.clone();
            damaged[damaged.length - 1] ^= 0x01;
            result = pair.server.unwrap(ByteBuffer.wrap(damaged), app);
            assertEquals(Status.OK, result.getStatus());
            assertEquals(0, result.bytesProduced());
            // garbage: likewise
            result = pair.server.unwrap(ByteBuffer.wrap(random(60, 4)), app);
            assertEquals(Status.OK, result.getStatus());
            assertEquals(0, result.bytesProduced());

            app.flip();
            byte[] received = new byte[app.remaining()];
            app.get(received);
            assertArrayEquals(two, Arrays.copyOf(received, two.length));
            assertArrayEquals(one, Arrays.copyOfRange(received, two.length, received.length));
            assertFalse(pair.server.isInboundDone());
            assertRoundTrip(pair, 300);
        }
    }

    @Test
    public void destinationTooSmallForDatagram() throws Exception {
        EnginePair pair = pair(null);
        pair.handshake();
        byte[] data = random(1000, 6);
        pair.wrap(pair.client, ByteBuffer.wrap(data));
        byte[] datagram = pair.toServer.pollDatagram();
        ByteBuffer src = ByteBuffer.wrap(datagram);
        SSLEngineResult result = pair.server.unwrap(src, ByteBuffer.allocate(100));
        assertEquals(Status.BUFFER_OVERFLOW, result.getStatus());
        assertEquals(0, result.bytesConsumed());
        assertEquals(0, src.position());
        ByteBuffer app = ByteBuffer.allocate(pair.server.getSession().getApplicationBufferSize());
        result = pair.server.unwrap(src, app);
        assertEquals(Status.OK, result.getStatus());
        assertEquals(data.length, result.bytesProduced());
    }
}
