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

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads the unencrypted start of a handshake that crossed an {@link EnginePair}: the groups a
 * client offered and sent key shares for, and the group the server took. Handshake messages are
 * put together again from TLS records and from DTLS fragments.
 */
final class HelloTrace {
    /** A ClientHello, a ServerHello or a HelloRetryRequest. */
    static final class Hello {
        /** Whether this is a HelloRetryRequest. */
        boolean retry;
        /** Whether the message carries the supported_versions extension, as (D)TLS 1.3 does. */
        boolean version13;
        final List<Integer> cipherSuites = new ArrayList<>();
        /** The supported_groups extension of a ClientHello, by name. */
        final List<String> supportedGroups = new ArrayList<>();
        /** The groups of the key_share extension, by name. */
        final List<String> keyShares = new ArrayList<>();
        /** Length of the handshake message body. */
        int length;

        @Override
        public String toString() {
            return (retry ? "retry " : "") + "groups=" + supportedGroups + " shares=" + keyShares;
        }
    }

    private static final int CHANGE_CIPHER_SPEC = 20;
    private static final int HANDSHAKE = 22;
    private static final int CLIENT_HELLO = 1;
    private static final int SERVER_HELLO = 2;
    private static final int HELLO_VERIFY_REQUEST = 3;
    private static final int SERVER_KEY_EXCHANGE = 12;
    private static final int SUPPORTED_GROUPS = 10;
    private static final int SUPPORTED_VERSIONS = 43;
    private static final int KEY_SHARE = 51;
    private static final int NAMED_CURVE = 3;
    /** The random of a ServerHello that is a HelloRetryRequest starts like this (RFC 8446, 4.1.3). */
    private static final byte[] RETRY_PREFIX = {(byte) 0xcf, 0x21, (byte) 0xad, 0x74, (byte) 0xe5, (byte) 0x9a};

    private static final Map<Integer, String> GROUPS = new HashMap<>();

    static {
        GROUPS.put(23, "secp256r1");
        GROUPS.put(24, "secp384r1");
        GROUPS.put(25, "secp521r1");
        GROUPS.put(26, "brainpoolP256r1");
        GROUPS.put(27, "brainpoolP384r1");
        GROUPS.put(28, "brainpoolP512r1");
        GROUPS.put(29, "x25519");
        GROUPS.put(30, "x448");
        GROUPS.put(41, "curveSM2");
        GROUPS.put(256, "ffdhe2048");
        GROUPS.put(257, "ffdhe3072");
        GROUPS.put(258, "ffdhe4096");
        GROUPS.put(259, "ffdhe6144");
        GROUPS.put(260, "ffdhe8192");
        GROUPS.put(4587, "SecP256r1MLKEM768");
        GROUPS.put(4588, "X25519MLKEM768");
        GROUPS.put(4589, "SecP384r1MLKEM1024");
    }

    /** Every ClientHello of the handshake, in order. */
    final List<Hello> clientHellos = new ArrayList<>();
    /** Every HelloRetryRequest and ServerHello of the handshake, in order. */
    final List<Hello> serverHellos = new ArrayList<>();
    /** Number of HelloVerifyRequest messages (DTLS 1.2 cookie exchange). */
    int helloVerifyRequests;
    /** The curve of a (D)TLS 1.2 ServerKeyExchange, or {@code null}. */
    String serverKeyExchangeCurve;

    private final boolean datagram;
    private final List<byte[]> fromClient = new ArrayList<>();
    private final List<byte[]> fromServer = new ArrayList<>();
    private boolean fromServerNow;
    private boolean done;

    private HelloTrace(boolean datagram) {
        this.datagram = datagram;
    }

    /** Starts recording; to be called before the handshake. */
    static HelloTrace attach(EnginePair pair) {
        HelloTrace trace = new HelloTrace(pair.isDatagram());
        pair.toServer.captureTo(trace.fromClient);
        pair.toClient.captureTo(trace.fromServer);
        return trace;
    }

    /** Reads the datagrams of a DTLS handshake that were recorded elsewhere, one list per direction. */
    static HelloTrace ofDatagrams(List<byte[]> fromClient, List<byte[]> fromServer) {
        HelloTrace trace = new HelloTrace(true);
        trace.fromClient.addAll(fromClient);
        trace.fromServer.addAll(fromServer);
        return trace.read();
    }

    /** Evaluates what was recorded; to be called after the handshake. */
    HelloTrace read() {
        clientHellos.clear();
        serverHellos.clear();
        helloVerifyRequests = 0;
        serverKeyExchangeCurve = null;
        for (int side = 0; side < 2; side++) {
            fromServerNow = side == 1;
            done = false;
            List<byte[]> chunks = fromServerNow ? fromServer : fromClient;
            if (datagram) {
                readDatagrams(chunks);
            } else {
                readStream(chunks);
            }
        }
        return this;
    }

    /** The last ServerHello, which is the one that is not a HelloRetryRequest. */
    Hello serverHello() {
        if (serverHellos.isEmpty() || serverHellos.get(serverHellos.size() - 1).retry) {
            throw new AssertionError("No ServerHello was seen: " + serverHellos);
        }
        return serverHellos.get(serverHellos.size() - 1);
    }

    /** The group of the key exchange: the key share of a (D)TLS 1.3 ServerHello or the curve of (D)TLS 1.2. */
    String group() {
        Hello hello = serverHello();
        if (!hello.keyShares.isEmpty()) {
            return hello.keyShares.get(0);
        }
        return serverKeyExchangeCurve;
    }

    boolean retried() {
        return !serverHellos.isEmpty() && serverHellos.get(0).retry;
    }

    // ---- records -----------------------------------------------------------------------------

    private static int u16(byte[] data, int at) {
        return ((data[at] & 0xff) << 8) | (data[at + 1] & 0xff);
    }

    private static int u24(byte[] data, int at) {
        return ((data[at] & 0xff) << 16) | u16(data, at + 1);
    }

    private void readStream(List<byte[]> chunks) {
        ByteArrayOutputStream joined = new ByteArrayOutputStream();
        for (byte[] chunk : chunks) {
            joined.write(chunk, 0, chunk.length);
        }
        byte[] stream = joined.toByteArray();
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        int taken = 0;
        for (int at = 0; !done && at + 5 <= stream.length;) {
            int type = stream[at] & 0xff;
            int length = u16(stream, at + 3);
            if (at + 5 + length > stream.length) {
                break;
            }
            if (type == CHANGE_CIPHER_SPEC) {
                // (D)TLS 1.2 encrypts from here on; TLS 1.3 sends it for middleboxes ahead of a second hello.
                done = fromServerNow && !serverHellos.isEmpty() && !serverHellos.get(serverHellos.size() - 1).retry;
            } else if (type != HANDSHAKE) {
                done = true;
            } else {
                handshake.write(stream, at + 5, length);
                byte[] messages = handshake.toByteArray();
                while (!done && taken + 4 <= messages.length && taken + 4 + u24(messages, taken + 1) <= messages.length) {
                    int size = u24(messages, taken + 1);
                    message(messages[taken] & 0xff, Arrays.copyOfRange(messages, taken + 4, taken + 4 + size));
                    taken += 4 + size;
                }
            }
            at += 5 + length;
        }
    }

    private void readDatagrams(List<byte[]> datagrams) {
        Map<Integer, byte[]> bodies = new HashMap<>();
        Map<Integer, BitSet> received = new HashMap<>();
        Map<Integer, Integer> types = new HashMap<>();
        int next = 0;
        for (byte[] packet : datagrams) {
            for (int at = 0; !done && at + 13 <= packet.length;) {
                int type = packet[at] & 0xff;
                if ((type & 0xe0) == 0x20) {
                    // DTLS 1.3 ciphertext; its header may leave the length out, so the datagram ends here.
                    break;
                }
                int epoch = u16(packet, at + 3);
                int length = u16(packet, at + 11);
                int end = at + 13 + length;
                if (end > packet.length) {
                    break;
                }
                if (type == HANDSHAKE && epoch == 0) {
                    for (int f = at + 13; f + 12 <= end;) {
                        int size = u24(packet, f + 1);
                        int sequence = u16(packet, f + 4);
                        int offset = u24(packet, f + 6);
                        int fragment = u24(packet, f + 9);
                        if (f + 12 + fragment > end || offset + fragment > size) {
                            throw new AssertionError("Malformed handshake fragment");
                        }
                        if (sequence >= next) {
                            if (!bodies.containsKey(sequence)) {
                                bodies.put(sequence, new byte[size]);
                                received.put(sequence, new BitSet(size));
                                types.put(sequence, packet[f] & 0xff);
                            }
                            System.arraycopy(packet, f + 12, bodies.get(sequence), offset, fragment);
                            received.get(sequence).set(offset, offset + fragment);
                        }
                        f += 12 + fragment;
                    }
                    while (!done && bodies.containsKey(next)
                        && received.get(next).cardinality() == bodies.get(next).length) {
                        message(types.get(next), bodies.remove(next));
                        next++;
                    }
                }
                at = end;
            }
            if (done) {
                return;
            }
        }
    }

    // ---- messages ----------------------------------------------------------------------------

    private void message(int type, byte[] body) {
        if (!fromServerNow) {
            if (type == CLIENT_HELLO) {
                clientHellos.add(hello(body, false));
            } else {
                done = true;
            }
            return;
        }
        if (type == HELLO_VERIFY_REQUEST) {
            helloVerifyRequests++;
        } else if (type == SERVER_HELLO) {
            Hello hello = hello(body, true);
            serverHellos.add(hello);
            // What follows the ServerHello of (D)TLS 1.3 is encrypted.
            done = hello.version13 && !hello.retry;
        } else if (type == SERVER_KEY_EXCHANGE) {
            if (body.length >= 3 && body[0] == NAMED_CURVE) {
                serverKeyExchangeCurve = groupName(u16(body, 1));
            }
            done = true;
        } else if (serverHellos.isEmpty()) {
            throw new AssertionError("Unexpected handshake message " + type + " ahead of the ServerHello");
        }
    }

    private static String groupName(int id) {
        String name = GROUPS.get(id);
        return name != null ? name : String.format("0x%04x", id);
    }

    private Hello hello(byte[] body, boolean server) {
        Hello hello = new Hello();
        hello.length = body.length;
        hello.retry = server && Arrays.equals(RETRY_PREFIX, Arrays.copyOfRange(body, 2, 2 + RETRY_PREFIX.length));
        int at = 2 + 32;
        at += 1 + (body[at] & 0xff);
        if (server) {
            at += 3;
        } else {
            if (datagram) {
                at += 1 + (body[at] & 0xff);
            }
            int end = at + 2 + u16(body, at);
            for (at += 2; at < end; at += 2) {
                hello.cipherSuites.add(u16(body, at));
            }
            at += 1 + (body[at] & 0xff);
        }
        if (at + 2 > body.length) {
            return hello;
        }
        int end = at + 2 + u16(body, at);
        at += 2;
        while (at + 4 <= end) {
            int type = u16(body, at);
            int length = u16(body, at + 2);
            int data = at + 4;
            if (type == SUPPORTED_VERSIONS) {
                hello.version13 = true;
            } else if (type == SUPPORTED_GROUPS && !server) {
                for (int i = data + 2; i + 2 <= data + length; i += 2) {
                    hello.supportedGroups.add(groupName(u16(body, i)));
                }
            } else if (type == KEY_SHARE && server) {
                hello.keyShares.add(groupName(u16(body, data)));
            } else if (type == KEY_SHARE) {
                for (int i = data + 2; i + 4 <= data + length; i += 4 + u16(body, i + 2)) {
                    hello.keyShares.add(groupName(u16(body, i)));
                }
            }
            at = data + length;
        }
        return hello;
    }
}
