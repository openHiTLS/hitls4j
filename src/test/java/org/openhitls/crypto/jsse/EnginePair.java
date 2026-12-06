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
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;

/** Two engines joined by an in-memory transport: a byte stream for TLS, datagrams for DTLS. */
final class EnginePair {
    /** Decides the fate of a datagram on its way to the peer. */
    interface Filter {
        /**
         * @param index zero-based number of the datagram within its direction
         * @return {@code true} to deliver the datagram, {@code false} to lose it
         */
        boolean deliver(int index, byte[] datagram);
    }

    /** One direction of the transport. */
    static final class Pipe {
        private final boolean datagram;
        private final Deque<byte[]> datagrams = new ArrayDeque<>();
        private ByteBuffer stream = ByteBuffer.allocate(1 << 16);
        private Filter filter;
        private List<byte[]> capture;
        private int sent;
        long bytes;

        Pipe(boolean datagram) {
            this.datagram = datagram;
        }

        void setFilter(Filter filter) {
            this.filter = filter;
        }

        /** Keeps a copy of everything that is sent in this direction, lost datagrams included. */
        void captureTo(List<byte[]> sink) {
            this.capture = sink;
        }

        int datagramsSent() {
            return sent;
        }

        boolean isEmpty() {
            return datagram ? datagrams.isEmpty() : stream.position() == 0;
        }

        /** Takes everything between position and limit of {@code produced}. */
        void put(ByteBuffer produced) {
            if (!produced.hasRemaining()) {
                return;
            }
            bytes += produced.remaining();
            if (capture != null) {
                byte[] copy = new byte[produced.remaining()];
                produced.duplicate().get(copy);
                capture.add(copy);
            }
            if (datagram) {
                byte[] packet = new byte[produced.remaining()];
                produced.get(packet);
                int index = sent++;
                if (filter == null || filter.deliver(index, packet)) {
                    datagrams.add(packet);
                }
                return;
            }
            if (stream.remaining() < produced.remaining()) {
                ByteBuffer larger = ByteBuffer.allocate(Math.max(stream.capacity() * 2,
                    stream.position() + produced.remaining()));
                stream.flip();
                larger.put(stream);
                stream = larger;
            }
            stream.put(produced);
        }

        void putFirst(byte[] packet) {
            datagrams.addFirst(packet);
        }

        byte[] pollDatagram() {
            return datagrams.poll();
        }

        /** Input for one unwrap call: the whole stream or the next datagram. */
        ByteBuffer next() {
            if (datagram) {
                return ByteBuffer.wrap(datagrams.peek());
            }
            stream.flip();
            return stream;
        }

        /** Gives back what an unwrap call left of {@link #next()}. */
        void done(ByteBuffer input) {
            if (datagram) {
                if (input.position() > 0) {
                    datagrams.poll();
                    if (input.hasRemaining()) {
                        // An engine may take one record at a time out of a datagram that holds several.
                        byte[] rest = new byte[input.remaining()];
                        input.get(rest);
                        datagrams.addFirst(rest);
                    }
                }
                return;
            }
            stream.compact();
        }
    }

    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

    final SSLEngine client;
    final SSLEngine server;
    final Pipe toServer;
    final Pipe toClient;
    final ByteArrayOutputStream clientReceived = new ByteArrayOutputStream();
    final ByteArrayOutputStream serverReceived = new ByteArrayOutputStream();
    private final boolean datagram;
    private boolean clientFinished;
    private boolean serverFinished;
    /** How long a stalled DTLS handshake is given to recover through retransmission. */
    long stallTimeoutMillis = 15_000;
    /** Upper limit for a whole DTLS handshake, retransmissions included. */
    long handshakeTimeoutMillis = 60_000;
    /** Prints every record that crosses the transport: {@code -Dhitls4j.test.trace=true}. */
    private final boolean trace = Boolean.getBoolean("hitls4j.test.trace");

    EnginePair(SSLEngine client, SSLEngine server, boolean datagram) {
        this.client = client;
        this.server = server;
        this.datagram = datagram;
        this.toServer = new Pipe(datagram);
        this.toClient = new Pipe(datagram);
        client.setUseClientMode(true);
        server.setUseClientMode(false);
    }

    /** TLS engines of the two contexts; the client believes it talks to localhost:4433. */
    static EnginePair tls(SSLContext clientContext, SSLContext serverContext) {
        return new EnginePair(clientContext.createSSLEngine("localhost", 4433), serverContext.createSSLEngine(),
            false);
    }

    /** DTLS engines of the two contexts. */
    static EnginePair dtls(SSLContext clientContext, SSLContext serverContext) {
        return new EnginePair(clientContext.createSSLEngine("localhost", 4433),
            serverContext.createSSLEngine("localhost", 50000), true);
    }

    boolean isDatagram() {
        return datagram;
    }

    boolean isHandshakeFinished() {
        return clientFinished && serverFinished;
    }

    /** Runs a handshake that has to fail and returns what the failing engine threw. */
    SSLException handshakeExpectingFailure() {
        try {
            handshake();
        } catch (SSLException e) {
            return e;
        }
        throw new AssertionError("The handshake succeeded: " + client.getSession().getProtocol() + " "
            + client.getSession().getCipherSuite());
    }

    /**
     * Carries the fatal alert of an engine that has failed over to its peer.
     *
     * @return what the peer threw on reading it
     */
    SSLException deliverAlert(SSLEngine failed) {
        SSLEngine peer = failed == client ? server : client;
        try {
            for (int i = 0; i < 8 && failed.getHandshakeStatus() == HandshakeStatus.NEED_WRAP; i++) {
                wrap(failed, EMPTY);
            }
        } catch (SSLException e) {
            throw new AssertionError("The failed engine could not hand out its alert", e);
        }
        if (inboundOf(peer).isEmpty()) {
            throw new AssertionError("The failed engine produced no alert");
        }
        try {
            for (int i = 0; i < 64 && !inboundOf(peer).isEmpty(); i++) {
                if (peer.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                    wrap(peer, EMPTY);
                } else {
                    unwrap(peer);
                }
            }
        } catch (SSLException e) {
            return e;
        }
        throw new AssertionError("The peer did not notice the alert");
    }

    // ---- single operations -------------------------------------------------------------------

    SSLEngineResult wrap(SSLEngine engine, ByteBuffer src) throws SSLException {
        ByteBuffer net = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
        SSLEngineResult result = engine.wrap(src, net);
        net.flip();
        if (result.bytesProduced() != net.remaining()) {
            throw new AssertionError("wrap reported " + result.bytesProduced() + " bytes but wrote "
                + net.remaining());
        }
        if (trace) {
            trace(engine, "wrap", records(net), result);
        }
        outboundOf(engine).put(net);
        note(engine, result);
        return result;
    }

    SSLEngineResult unwrap(SSLEngine engine) throws SSLException {
        Pipe in = inboundOf(engine);
        ByteBuffer app = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
        ByteBuffer input = in.next();
        int before = input.position();
        String offered = trace ? records(input) : null;
        int taken;
        SSLEngineResult result;
        try {
            result = engine.unwrap(input, app);
        } catch (SSLException | RuntimeException e) {
            if (trace) {
                System.out.println(name(engine) + " unwrap " + offered + " => " + e);
            }
            throw e;
        } finally {
            taken = input.position() - before;
            in.done(input);
        }
        if (trace) {
            trace(engine, "unwrap", offered, result);
        }
        if (result.bytesConsumed() != taken) {
            throw new AssertionError("unwrap reported " + result.bytesConsumed() + " bytes consumed but took "
                + taken);
        }
        app.flip();
        if (result.bytesProduced() != app.remaining()) {
            throw new AssertionError("unwrap reported " + result.bytesProduced() + " bytes but delivered "
                + app.remaining());
        }
        receivedBy(engine).write(app.array(), 0, app.remaining());
        note(engine, result);
        return result;
    }

    private String name(SSLEngine engine) {
        return (engine == client ? "client" : "server") + "[" + engine.getClass().getSimpleName() + "]";
    }

    private void trace(SSLEngine engine, String operation, String records, SSLEngineResult result) {
        System.out.println(name(engine) + " " + operation + " " + records + " => " + result.getStatus()
            + "/" + result.getHandshakeStatus() + " consumed=" + result.bytesConsumed() + " produced="
            + result.bytesProduced());
    }

    /** Record headers found in {@code data}: content type, epoch and length. */
    private String records(ByteBuffer data) {
        StringBuilder text = new StringBuilder("[");
        ByteBuffer view = data.duplicate();
        int header = datagram ? 13 : 5;
        while (view.remaining() >= header) {
            int start = view.position();
            int type = view.get(start) & 0xff;
            if (datagram && (type & 0xe0) == 0x20) {
                // DTLS 1.3 unified header: its length is optional, so the rest is not walked.
                text.append("ciphertext/").append(view.remaining()).append(' ');
                break;
            }
            int length = ((view.get(start + header - 2) & 0xff) << 8) | (view.get(start + header - 1) & 0xff);
            text.append(type == 20 ? "ccs" : type == 21 ? "alert" : type == 22 ? "handshake"
                : type == 23 ? "data" : type == 26 ? "ack" : "type" + type);
            if (datagram) {
                int epoch = ((view.get(start + 3) & 0xff) << 8) | (view.get(start + 4) & 0xff);
                text.append("(epoch ").append(epoch).append(", seq ").append(view.get(start + 10) & 0xff);
                if (type == 22 && epoch == 0 && view.remaining() >= header + 12) {
                    text.append(", msg ").append(view.get(start + header) & 0xff).append(" #")
                        .append(view.get(start + header + 5) & 0xff);
                }
                text.append(')');
            } else if (type == 22 && view.remaining() > header) {
                text.append("(msg ").append(view.get(start + header) & 0xff).append(')');
            }
            text.append('/').append(length).append(' ');
            if (view.remaining() < header + length) {
                break;
            }
            view.position(start + header + length);
        }
        return text.toString().trim() + "]";
    }

    private void note(SSLEngine engine, SSLEngineResult result) {
        if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
            // The JDK's engine reports FINISHED once more for a TLS 1.3 NewSessionTicket; this one must not.
            boolean again = engine == client ? clientFinished : serverFinished;
            if (again && engine instanceof HiTlsEngine) {
                throw new AssertionError(name(engine) + " reported FINISHED twice");
            }
            if (engine == client) {
                clientFinished = true;
            } else {
                serverFinished = true;
            }
        }
    }

    Pipe outboundOf(SSLEngine engine) {
        return engine == client ? toServer : toClient;
    }

    Pipe inboundOf(SSLEngine engine) {
        return engine == client ? toClient : toServer;
    }

    private ByteArrayOutputStream receivedBy(SSLEngine engine) {
        return engine == client ? clientReceived : serverReceived;
    }

    // ---- handshake ---------------------------------------------------------------------------

    /** Runs the handshake to completion on both sides and delivers whatever follows it. */
    void handshake() throws SSLException {
        client.beginHandshake();
        server.beginHandshake();
        long stalledSince = 0;
        long deadline = System.currentTimeMillis() + handshakeTimeoutMillis;
        while (!(clientFinished && serverFinished && toClient.isEmpty() && toServer.isEmpty()
            && idle(client) && idle(server))) {
            boolean progress = advance(client);
            progress |= advance(server);
            if (datagram && System.currentTimeMillis() > deadline) {
                throw new AssertionError("Handshake did not finish in time: " + describe());
            }
            if (progress) {
                stalledSince = 0;
                continue;
            }
            if (!datagram) {
                throw new AssertionError("Handshake stalled: " + describe());
            }
            // Lost datagrams are recovered by the retransmission timers.
            long now = System.currentTimeMillis();
            if (stalledSince == 0) {
                stalledSince = now;
            } else if (now - stalledSince > stallTimeoutMillis) {
                throw new AssertionError("Handshake stalled: " + describe());
            }
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted");
            }
            retransmit(client);
            retransmit(server);
        }
    }

    private static boolean idle(SSLEngine engine) {
        HandshakeStatus status = engine.getHandshakeStatus();
        return status == HandshakeStatus.NOT_HANDSHAKING || status == HandshakeStatus.FINISHED;
    }

    private void retransmit(SSLEngine engine) throws SSLException {
        if (engine.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP) {
            SSLEngineResult result = wrap(engine, EMPTY);
            while (result.getHandshakeStatus() == HandshakeStatus.NEED_WRAP && result.bytesProduced() > 0) {
                result = wrap(engine, EMPTY);
            }
        }
    }

    /** Lets one engine do the next thing its handshake status asks for. */
    boolean advance(SSLEngine engine) throws SSLException {
        HandshakeStatus status = engine.getHandshakeStatus();
        switch (status) {
            case NEED_WRAP: {
                SSLEngineResult result = wrap(engine, EMPTY);
                return result.bytesProduced() > 0 || result.getHandshakeStatus() != HandshakeStatus.NEED_WRAP;
            }
            case NEED_TASK: {
                Runnable task;
                while ((task = engine.getDelegatedTask()) != null) {
                    task.run();
                }
                return true;
            }
            case NEED_UNWRAP:
            case NOT_HANDSHAKING:
            case FINISHED: {
                if (inboundOf(engine).isEmpty()) {
                    return false;
                }
                SSLEngineResult result = unwrap(engine);
                return result.bytesConsumed() > 0 || result.getHandshakeStatus() != status;
            }
            default: {
                // NEED_UNWRAP_AGAIN (Java 9+): the engine works on data it has buffered.
                ByteBuffer app = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
                SSLEngineResult result = engine.unwrap(EMPTY, app);
                app.flip();
                receivedBy(engine).write(app.array(), 0, app.remaining());
                note(engine, result);
                return true;
            }
        }
    }

    String describe() {
        return "client=" + client.getHandshakeStatus() + (clientFinished ? "(finished)" : "")
            + ", server=" + server.getHandshakeStatus() + (serverFinished ? "(finished)" : "")
            + ", toServerEmpty=" + toServer.isEmpty() + ", toClientEmpty=" + toClient.isEmpty();
    }

    // ---- application data --------------------------------------------------------------------

    /** Sends {@code data} from one engine and returns what the other one receives. */
    byte[] transfer(SSLEngine from, byte[] data) throws SSLException {
        SSLEngine to = from == client ? server : client;
        ByteArrayOutputStream sink = receivedBy(to);
        sink.reset();
        ByteBuffer src = ByteBuffer.wrap(data);
        while (src.hasRemaining()) {
            SSLEngineResult result = wrap(from, src);
            if (result.getStatus() != Status.OK) {
                throw new AssertionError("wrap: " + result);
            }
            if (result.bytesConsumed() == 0 && result.bytesProduced() == 0) {
                throw new AssertionError("wrap made no progress: " + result);
            }
        }
        deliver(to);
        byte[] received = sink.toByteArray();
        sink.reset();
        return received;
    }

    /** Unwraps everything that is in transit to {@code engine}. */
    void deliver(SSLEngine engine) throws SSLException {
        Pipe in = inboundOf(engine);
        while (!in.isEmpty()) {
            SSLEngineResult result = unwrap(engine);
            if (result.getStatus() == Status.CLOSED) {
                return;
            }
            if (result.getStatus() != Status.OK) {
                throw new AssertionError("unwrap: " + result);
            }
            if (result.bytesConsumed() == 0 && result.bytesProduced() == 0) {
                throw new AssertionError("unwrap made no progress: " + result);
            }
        }
    }

    /** Wraps until the engine has nothing more to send. */
    void flush(SSLEngine engine) throws SSLException {
        while (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
            SSLEngineResult result = wrap(engine, EMPTY);
            if (result.bytesProduced() == 0) {
                return;
            }
        }
    }

    /** Orderly shutdown started by {@code initiator}; both engines end up fully closed. */
    void close(SSLEngine initiator) throws SSLException {
        SSLEngine other = initiator == client ? server : client;
        initiator.closeOutbound();
        drainClose(initiator);
        deliver(other);
        // An engine that supports a half-closed connection waits for this before it answers.
        other.closeOutbound();
        drainClose(other);
        deliver(initiator);
        if (!initiator.isInboundDone()) {
            initiator.closeInbound();
        }
    }

    private void drainClose(SSLEngine engine) throws SSLException {
        for (int i = 0; i < 16 && !engine.isOutboundDone(); i++) {
            wrap(engine, EMPTY);
        }
        if (!engine.isOutboundDone()) {
            throw new AssertionError("outbound side did not finish closing");
        }
    }
}
