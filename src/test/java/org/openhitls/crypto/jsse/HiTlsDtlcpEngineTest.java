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
import static org.junit.Assume.assumeTrue;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.ExternalResource;
import org.openhitls.crypto.BaseTest;

/** What DTLCP does with datagrams: cookies, loss, packet size, replay. */
public class HiTlsDtlcpEngineTest extends BaseTest {
    @ClassRule
    public static final ExternalResource PROVIDER = TlcpPki.providerFirst();

    private static final String ECC = "TLS_ECC_SM4_GCM_SM3";
    private static final String ECDHE = "TLS_ECDHE_SM4_GCM_SM3";

    private static EnginePair pair() {
        return EnginePair.dtls(TlcpPki.context("DTLCP"), TlcpPki.context("DTLCP", TlcpPki.server().both()));
    }

    private static EnginePair mutual(String suite) {
        EnginePair pair = EnginePair.dtls(TlcpPki.context("DTLCP", TlcpPki.client().both()),
            TlcpPki.context("DTLCP", TlcpPki.server().both()));
        pair.client.setEnabledCipherSuites(new String[] {suite});
        pair.server.setEnabledCipherSuites(new String[] {suite});
        pair.server.setNeedClientAuth(true);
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

    private static boolean hasPacketSizeApi() {
        SSLParameters parameters = new SSLParameters();
        PlatformApi.setMaximumPacketSize(parameters, 1234);
        return PlatformApi.getMaximumPacketSize(parameters) == 1234;
    }

    private static void setMaximumPacketSize(SSLEngine engine, int size) {
        SSLParameters parameters = engine.getSSLParameters();
        PlatformApi.setMaximumPacketSize(parameters, size);
        engine.setSSLParameters(parameters);
    }

    private static int uint16(byte[] data, int at) {
        return ((data[at] & 0xff) << 8) | (data[at + 1] & 0xff);
    }

    @Test
    public void socketsAreNotAvailable() {
        SSLContext context = TlcpPki.context("DTLCP");
        assertThrows(UnsupportedOperationException.class, context::getSocketFactory);
        UnsupportedOperationException failure =
            assertThrows(UnsupportedOperationException.class, context::getServerSocketFactory);
        assertTrue(failure.getMessage(), failure.getMessage().contains("DTLCP"));
    }

    /** The cookie exchange and every record after it use the version of DTLCP, 0x0101. */
    @Test
    public void recordsCarryTheDtlcpVersion() throws Exception {
        EnginePair pair = mutual(ECDHE);
        List<byte[]> fromClient = new ArrayList<>();
        List<byte[]> fromServer = new ArrayList<>();
        pair.toServer.captureTo(fromClient);
        pair.toClient.captureTo(fromServer);
        pair.handshake();
        assertRoundTrip(pair, 100);

        byte[] request = fromServer.get(0);
        assertEquals("content type handshake", 22, request[0]);
        assertEquals("epoch", 0, uint16(request, 3));
        assertEquals("hello_verify_request", 3, request[13]);
        assertEquals("server_version", 0x0101, uint16(request, 25));
        assertEquals("client_hello", 1, fromClient.get(1)[13]);
        for (List<byte[]> direction : Arrays.asList(fromClient, fromServer)) {
            for (byte[] packet : direction) {
                assertEquals("version of " + Arrays.toString(Arrays.copyOf(packet, 14)), 0x0101, uint16(packet, 1));
            }
        }
    }

    // ---- loss --------------------------------------------------------------------------------

    /** Every datagram of the handshake is lost once, in either direction. */
    @Test
    public void lostHandshakeDatagramsAreSentAgain() throws Exception {
        EnginePair complete = mutual(ECDHE);
        complete.handshake();
        int fromClient = complete.toServer.datagramsSent();
        int fromServer = complete.toClient.datagramsSent();
        List<EnginePair> pairs = new ArrayList<>();
        for (int i = 0; i < fromClient + fromServer; i++) {
            int lost = i < fromClient ? i : i - fromClient;
            EnginePair pair = mutual(ECDHE);
            (i < fromClient ? pair.toServer : pair.toClient).setFilter((index, datagram) -> index != lost);
            pairs.add(pair);
        }
        // Each of them waits for a timer; they wait side by side.
        List<Throwable> failures = new ArrayList<>();
        List<Thread> threads = new ArrayList<>();
        for (EnginePair pair : pairs) {
            Thread thread = new Thread(() -> {
                try {
                    pair.handshake();
                    assertEquals("DTLCPv1.1", pair.client.getSession().getProtocol());
                    assertArrayEquals(TlcpPki.client().certificates(), pair.server.getSession().getPeerCertificates());
                    assertRoundTrip(pair, 100);
                } catch (Exception | AssertionError e) {
                    synchronized (failures) {
                        failures.add(new AssertionError("Lost datagram " + pairs.indexOf(pair) + " of "
                            + fromClient + " from the client and " + fromServer + " from the server", e));
                    }
                }
            });
            threads.add(thread);
            thread.start();
        }
        for (Thread thread : threads) {
            thread.join();
        }
        if (!failures.isEmpty()) {
            throw new AssertionError(failures.size() + " of " + pairs.size() + " failed", failures.get(0));
        }
    }

    @Test
    public void lostHelloVerifyRequestIsSentAgain() throws Exception {
        EnginePair pair = pair();
        List<byte[]> fromServer = new ArrayList<>();
        pair.toClient.captureTo(fromServer);
        pair.toClient.setFilter((index, datagram) -> index != 0);
        pair.handshake();
        assertRoundTrip(pair, 100);
        assertEquals("hello_verify_request", 3, fromServer.get(0)[13]);
        assertEquals("hello_verify_request", 3, fromServer.get(1)[13]);
    }

    private static boolean hasChangeCipherSpec(byte[] datagram) {
        for (int at = 0; at + 13 <= datagram.length; at += 13 + uint16(datagram, at + 11)) {
            if (datagram[at] == 20) {
                return true;
            }
        }
        return false;
    }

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
     * Nothing acknowledges the last flight. Whoever sent it is done and has to send it again when the
     * peer repeats its Finished: the server after a full handshake, the client after a resumed one.
     */
    @Test
    public void lostLastFlightIsSentAgain() throws Exception {
        for (String suite : new String[] {ECC, ECDHE}) {
            SSLContext client = TlcpPki.context("DTLCP", TlcpPki.client().both());
            SSLContext server = TlcpPki.context("DTLCP", TlcpPki.server().both());
            byte[] id = null;
            for (boolean resumed : new boolean[] {false, true}) {
                EnginePair pair = EnginePair.dtls(client, server);
                pair.client.setEnabledCipherSuites(new String[] {suite});
                pair.server.setEnabledCipherSuites(new String[] {suite});
                EnginePair.Pipe last = resumed ? pair.toServer : pair.toClient;
                SSLEngine sender = resumed ? pair.client : pair.server;
                List<byte[]> sent = new ArrayList<>();
                last.captureTo(sent);
                last.setFilter(firstChangeCipherSpecIsLost());
                pair.handshake();
                assertEquals(HandshakeStatus.NOT_HANDSHAKING, sender.getHandshakeStatus());
                assertRoundTrip(pair, 100);
                long flights = sent.stream().filter(HiTlsDtlcpEngineTest::hasChangeCipherSpec).count();
                assertEquals(suite + (resumed ? ", resumed" : ""), 2, flights);
                if (resumed) {
                    assertArrayEquals(id, pair.client.getSession().getId());
                }
                id = pair.client.getSession().getId();
            }
        }
    }

    @Test
    public void retransmissionsCanBeDisabled() throws Exception {
        assumeTrue("SSLParameters has no enableRetransmissions on this runtime", hasPacketSizeApi());
        EnginePair pair = pair();
        SSLParameters parameters = pair.client.getSSLParameters();
        assertTrue(PlatformApi.getEnableRetransmissions(parameters));
        PlatformApi.setEnableRetransmissions(parameters, false);
        pair.client.setSSLParameters(parameters);
        pair.client.beginHandshake();
        pair.flush(pair.client);
        assertEquals(HandshakeStatus.NEED_UNWRAP, pair.client.getHandshakeStatus());
        Thread.sleep(1350);
        assertEquals(0, pair.wrap(pair.client, ByteBuffer.allocate(0)).bytesProduced());
        pair.handshake();
        assertRoundTrip(pair, 100);
    }

    // ---- packet size -------------------------------------------------------------------------

    @Test
    public void maximumPacketSizeIsRespected() throws Exception {
        assumeTrue("SSLParameters has no maximumPacketSize on this runtime", hasPacketSizeApi());
        for (String suite : new String[] {ECC, "TLS_ECDHE_SM4_CBC_SM3"}) {
            for (int limit : new int[] {300, 600, 1200}) {
                EnginePair pair = mutual(suite);
                setMaximumPacketSize(pair.client, limit);
                setMaximumPacketSize(pair.server, limit);
                List<Integer> sizes = new ArrayList<>();
                EnginePair.Filter recorder = (index, datagram) -> {
                    sizes.add(datagram.length);
                    return true;
                };
                pair.toServer.setFilter(recorder);
                pair.toClient.setFilter(recorder);
                pair.handshake();
                assertRoundTrip(pair, 5000);
                int largest = sizes.stream().mapToInt(Integer::intValue).max().getAsInt();
                String label = suite + ", limit " + limit + ": largest datagram " + largest;
                assertTrue(label, largest <= limit && largest > limit / 2);
            }
        }
    }

    // ---- application data --------------------------------------------------------------------

    @Test
    public void duplicatedAndReorderedApplicationData() throws Exception {
        for (String suite : new String[] {ECC, "TLS_ECC_SM4_CBC_SM3"}) {
            EnginePair pair = mutual(suite);
            pair.handshake();
            byte[] one = random(100, 1);
            byte[] two = random(200, 2);
            pair.wrap(pair.client, ByteBuffer.wrap(one));
            pair.wrap(pair.client, ByteBuffer.wrap(two));
            byte[] first = pair.toServer.pollDatagram();
            byte[] second = pair.toServer.pollDatagram();
            ByteBuffer app = ByteBuffer.allocate(pair.server.getSession().getApplicationBufferSize());
            assertEquals(two.length, pair.server.unwrap(ByteBuffer.wrap(second), app).bytesProduced());
            assertEquals(one.length, pair.server.unwrap(ByteBuffer.wrap(first), app).bytesProduced());
            byte[] forged = first.clone();
            forged[10] ^= 0x40;
            for (byte[] dropped : new byte[][] {second, first, forged}) {
                SSLEngineResult result = pair.server.unwrap(ByteBuffer.wrap(dropped), app);
                assertEquals(Status.OK, result.getStatus());
                assertEquals(dropped.length, result.bytesConsumed());
                assertEquals(0, result.bytesProduced());
            }
            assertFalse(pair.server.isInboundDone());
            assertRoundTrip(pair, 100);
        }
    }
}
