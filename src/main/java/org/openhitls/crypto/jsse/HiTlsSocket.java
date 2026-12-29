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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketOption;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiFunction;
import java.util.function.Function;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLProtocolException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/**
 * {@link SSLSocket} that runs a {@link HiTlsEngine} over blocking socket streams. The socket is
 * either the transport itself or layered on top of an existing connected socket.
 */
final class HiTlsSocket extends SSLSocket {
    /** Room for the largest record a TLS 1.2 peer may send (RFC 5246: 2^14 + 2048 plus header). */
    private static final int NETWORK_BUFFER_SIZE = 5 + 16384 + 2048;
    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);
    /**
     * When true, reaching the end of the stream without the peer's close_notify raises a
     * truncation error instead of a plain end of stream.
     */
    private static final boolean REQUIRE_CLOSE_NOTIFY =
        Boolean.getBoolean("com.sun.net.ssl.requireCloseNotify");

    private final HiTlsEngine engine;
    /** The transport of a layered socket, null if this socket is its own transport. */
    private final Socket underlying;
    private final boolean autoClose;
    /** Data of a layered server socket that was read before the socket was handed over. */
    private InputStream consumed;

    private final ReentrantLock handshakeLock = new ReentrantLock();
    private final ReentrantLock readLock = new ReentrantLock();
    private final Object inputShutdownLock = new Object();
    private final ReentrantLock writeLock = new ReentrantLock();
    private final AtomicBoolean closeStarted = new AtomicBoolean();
    private final List<HandshakeCompletedListener> listeners = new CopyOnWriteArrayList<>();
    private final AppInputStream appInput = new AppInputStream();
    private final AppOutputStream appOutput = new AppOutputStream();

    private InputStream socketIn;
    private OutputStream socketOut;
    /** Bytes read from the transport that the engine has not taken yet; kept in read mode. */
    private final ByteBuffer netIn = ByteBuffer.allocate(NETWORK_BUFFER_SIZE);
    private final ByteBuffer netOut = ByteBuffer.allocate(HiTlsSession.TLS_PACKET_BUFFER_SIZE);
    /** Decrypted data the application has not read yet; kept in read mode. */
    private final ByteBuffer appIn = ByteBuffer.allocate(HiTlsSession.APPLICATION_BUFFER_SIZE);
    private volatile boolean handshakeCompleted;
    private volatile boolean inputEnded;
    private BiFunction<SSLSocket, List<String>, String> alpnSelector;

    /** An unconnected socket, also used for the sockets a server socket accepts. */
    HiTlsSocket(HiTlsContextData context, SSLParametersImpl params) {
        super();
        this.underlying = null;
        this.autoClose = true;
        this.engine = newEngine(context, params);
    }

    HiTlsSocket(HiTlsContextData context, SSLParametersImpl params, String host, int port,
            InetAddress localAddress, int localPort) throws IOException {
        this(context, params);
        try {
            if (localAddress != null || localPort > 0) {
                bind(new InetSocketAddress(localAddress, localPort));
            }
            connect(host != null ? new InetSocketAddress(host, port)
                : new InetSocketAddress(InetAddress.getByName(null), port));
        } catch (IOException | RuntimeException e) {
            // A socket that fails to connect is closed, as java.net.Socket does: the
            // application never sees it, so no one else will.
            closeAfterFailedConnect(e);
            throw e;
        }
    }

    HiTlsSocket(HiTlsContextData context, SSLParametersImpl params, InetAddress address, int port,
            InetAddress localAddress, int localPort) throws IOException {
        this(context, params);
        try {
            if (localAddress != null || localPort > 0) {
                bind(new InetSocketAddress(localAddress, localPort));
            }
            connect(new InetSocketAddress(address, port));
        } catch (IOException | RuntimeException e) {
            closeAfterFailedConnect(e);
            throw e;
        }
    }

    /**
     * Closes a socket whose constructor is failing. The constructor's own failure is what the
     * caller sees; a failure of this last-minute close is attached to it rather than lost.
     */
    private void closeAfterFailedConnect(Throwable cause) {
        try {
            close();
        } catch (IOException | RuntimeException closeFailure) {
            cause.addSuppressed(closeFailure);
        }
    }

    /** A socket layered over a connected one. */
    HiTlsSocket(HiTlsContextData context, SSLParametersImpl params, Socket underlying, String host, int port,
            InputStream consumed, boolean autoClose) throws IOException {
        super();
        if (underlying == null) {
            throw new NullPointerException("socket");
        }
        if (!underlying.isConnected()) {
            throw new SocketException("Underlying socket is not connected");
        }
        this.underlying = underlying;
        this.autoClose = autoClose;
        this.consumed = consumed;
        this.engine = newEngine(context, params);
        if (host != null) {
            engine.setPeer(host, port);
        }
    }

    private HiTlsEngine newEngine(HiTlsContextData context, SSLParametersImpl params) {
        HiTlsEngine created = new HiTlsEngine(context, params, null, -1);
        created.setSocket(this);
        created.confirmMode();
        Buffers.limit(netIn, 0);
        Buffers.limit(appIn, 0);
        return created;
    }

    // ---- connection --------------------------------------------------------------------------

    @Override
    public void connect(SocketAddress endpoint) throws IOException {
        connect(endpoint, 0);
    }

    @Override
    public void connect(SocketAddress endpoint, int timeout) throws IOException {
        if (underlying != null) {
            throw new SocketException("Underlying socket is already connected");
        }
        if (!(endpoint instanceof InetSocketAddress)) {
            throw new SocketException("Cannot handle non-Inet socket addresses");
        }
        super.connect(endpoint, timeout);
        InetSocketAddress address = (InetSocketAddress) endpoint;
        // getHostString does not trigger a reverse lookup.
        engine.setPeer(address.getHostString(), address.getPort());
    }

    private void checkOpen() throws SocketException {
        if (closeStarted.get() || isClosed()) {
            throw new SocketException("Socket is closed");
        }
    }

    private void checkConnected() throws SocketException {
        checkOpen();
        if (!isConnected()) {
            throw new SocketException("Socket is not connected");
        }
    }

    private void prepareStreams() throws IOException {
        if (socketIn != null) {
            return;
        }
        if (!isConnected()) {
            throw new SocketException("Socket is not connected");
        }
        if (engine.getPeerHost() == null) {
            // An accepted socket, or a layered one that was created without a host name.
            InetAddress peer = getInetAddress();
            if (peer != null) {
                engine.setPeer(peer.getHostAddress(), getPort());
            }
        }
        socketOut = underlying != null ? underlying.getOutputStream() : super.getOutputStream();
        socketIn = underlying != null ? underlying.getInputStream() : super.getInputStream();
    }

    // ---- handshake ---------------------------------------------------------------------------

    @Override
    public void startHandshake() throws IOException {
        if (handshakeCompleted) {
            return;
        }
        if (handshakeLock.isHeldByCurrentThread()) {
            throw new SSLHandshakeException("Handshake already in progress");
        }
        handshakeLock.lock();
        try {
            if (handshakeCompleted) {
                return;
            }
            checkOpen();
            readLock.lock();
            writeLock.lock();
            try {
                prepareStreams();
                engine.beginHandshake();
                runHandshake();
                engine.finishSocketHandshake();
                handshakeCompleted = true;
            } catch (SocketTimeoutException e) {
                // A read timeout leaves the handshake resumable. runHandshake aborts timed-out writes.
                throw e;
            } catch (IOException | RuntimeException | Error e) {
                abort(e);
                throw e;
            } finally {
                writeLock.unlock();
                readLock.unlock();
            }
        } finally {
            handshakeLock.unlock();
        }
        if (!listeners.isEmpty()) {
            HandshakeCompletedEvent event = new HandshakeCompletedEvent(this, engine.getSession());
            for (HandshakeCompletedListener listener : listeners) {
                try {
                    listener.handshakeCompleted(event);
                } catch (RuntimeException e) {
                    // a listener must not break the connection
                }
            }
        }
    }

    private void runHandshake() throws IOException {
        while (true) {
            checkOpen();
            HandshakeStatus status = engine.getHandshakeStatus();
            if (status == HandshakeStatus.NEED_WRAP) {
                try {
                    flushEngine();
                } catch (SocketTimeoutException e) {
                    // A write may have consumed part of the flight. Only reads can be retried.
                    abort(e);
                    throw e;
                }
            } else if (status == HandshakeStatus.NEED_UNWRAP) {
                SSLEngineResult result = unwrapRecord();
                if (result == null) {
                    throw new SSLHandshakeException("Remote host terminated the handshake");
                }
                if (result.getStatus() == Status.CLOSED && !engine.isHandshakeFinished()) {
                    SSLHandshakeException failure =
                        new SSLHandshakeException("Connection closed by the peer during the handshake");
                    flushResponse(failure);
                    throw failure;
                }
            } else {
                break;
            }
        }
    }

    /**
     * Feeds the engine until it has consumed one record. Called with the read lock held and
     * {@code appIn} drained.
     *
     * @return the engine result, or null if the transport reached end of stream
     */
    private SSLEngineResult unwrapRecord() throws IOException {
        while (true) {
            Buffers.clear(appIn);
            SSLEngineResult result;
            boolean completed = false;
            try {
                result = engine.unwrap(netIn, appIn);
                Buffers.flip(appIn);
                completed = true;
            } catch (SSLException e) {
                // Give the peer the alert that explains the failure.
                flushResponse(e);
                throw e;
            } finally {
                if (!completed) {
                    // Any failure must not leave a stale buffer behind: the next read would
                    // return whatever the previous decrypt left in appIn.
                    Buffers.limit(appIn, 0);
                }
            }
            switch (result.getStatus()) {
                case BUFFER_UNDERFLOW:
                    if (!fillNetworkBuffer()) {
                        return null;
                    }
                    break;
                case BUFFER_OVERFLOW:
                    throw new SSLException("Record does not fit into the application buffer");
                default:
                    return result;
            }
        }
    }

    /** Reads more bytes from the transport. Returns false at end of stream. */
    private boolean fillNetworkBuffer() throws IOException {
        // A reusable transport may carry another protocol immediately after close_notify.
        int limit = autoClose ? netIn.capacity() : HiTlsEngine.tlsRecordLength(netIn);
        netIn.compact();
        try {
            Buffers.limit(netIn, limit);
            if (!netIn.hasRemaining()) {
                throw new SSLException("Record does not fit into the network buffer");
            }
            int read = -1;
            if (consumed != null) {
                read = consumed.read(netIn.array(), netIn.arrayOffset() + netIn.position(), netIn.remaining());
                if (read < 0) {
                    consumed = null;
                }
            }
            if (read < 0) {
                read = socketIn.read(netIn.array(), netIn.arrayOffset() + netIn.position(), netIn.remaining());
            }
            if (read < 0) {
                return false;
            }
            Buffers.advance(netIn, read);
            return true;
        } finally {
            Buffers.flip(netIn);
        }
    }

    /** Writes everything the engine has queued to the transport. Takes the write lock. */
    private void flushEngine() throws IOException {
        writeLock.lock();
        try {
            boolean wrote = false;
            while (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                Buffers.clear(netOut);
                SSLEngineResult result = engine.wrap(EMPTY, netOut);
                Buffers.flip(netOut);
                if (netOut.hasRemaining()) {
                    socketOut.write(netOut.array(), netOut.arrayOffset(), netOut.limit());
                    wrote = true;
                } else if (result.getStatus() != Status.OK) {
                    break;
                }
            }
            if (wrote) {
                socketOut.flush();
            }
        } finally {
            writeLock.unlock();
        }
    }

    /** Best-effort reply. Preserve the failure that triggered an alert, if any. */
    private void flushResponse(SSLException failure) {
        try {
            if (socketOut != null) {
                flushEngine();
            }
        } catch (IOException | RuntimeException | Error e) {
            if (failure != null) {
                preserveFailure(failure, e);
            } else if (e instanceof Error) {
                throw (Error) e;
            }
        }
    }

    private void abort(Throwable failure) {
        engine.abortSocketHandshake(failure);
        try {
            close();
        } catch (IOException | RuntimeException | Error cleanup) {
            preserveFailure(failure, cleanup);
        }
    }

    /** Keep the first failure unless only the second is fatal. */
    private static void preserveFailure(Throwable failure, Throwable secondary) {
        if (isFatal(secondary) && !isFatal(failure)) {
            secondary.addSuppressed(failure);
            throw (Error) secondary;
        }
        if (failure != secondary) {
            failure.addSuppressed(secondary);
        }
    }

    @SuppressWarnings("removal")
    private static boolean isFatal(Throwable failure) {
        return failure instanceof ThreadDeath || failure instanceof VirtualMachineError;
    }

    // ---- application data --------------------------------------------------------------------

    @Override
    public InputStream getInputStream() throws IOException {
        checkConnected();
        if (isInputShutdown()) {
            throw new SocketException("Socket input is shut down");
        }
        return appInput;
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        checkConnected();
        return appOutput;
    }

    private final class AppInputStream extends InputStream {
        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int read = read(one, 0, 1);
            return read < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            if (buffer == null) {
                throw new NullPointerException("buffer");
            }
            if (offset < 0 || length < 0 || length > buffer.length - offset) {
                throw new IndexOutOfBoundsException();
            }
            if (length == 0) {
                return 0;
            }
            startHandshake();
            readLock.lock();
            try {
                while (true) {
                    checkOpen();
                    if (inputEnded) {
                        return -1;
                    }
                    if (appIn.hasRemaining()) {
                        break;
                    }
                    SSLEngineResult result;
                    try {
                        result = unwrapRecord();
                    } catch (SocketTimeoutException e) {
                        throw e;
                    } catch (SSLException e) {
                        inputEnded = true;
                        throw e;
                    }
                    if (result == null) {
                        // End of stream without close_notify. By default this is reported as a
                        // plain end of stream; with the requireCloseNotify property it is an error.
                        synchronized (inputShutdownLock) {
                            if (REQUIRE_CLOSE_NOTIFY && !inputEnded) {
                                throw new SSLProtocolException("Remote host terminated the connection");
                            }
                            inputEnded = true;
                        }
                        try {
                            engine.closeInbound();
                        } catch (SSLException e) {
                            // truncation is not treated as an error here
                        }
                        return -1;
                    }
                    if (result.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                        // The stack answers something on its own, e.g. close_notify or KeyUpdate.
                        flushResponse(null);
                    }
                    if (result.getStatus() == Status.CLOSED && !appIn.hasRemaining()) {
                        inputEnded = true;
                        return -1;
                    }
                }
                int count = Math.min(length, appIn.remaining());
                appIn.get(buffer, offset, count);
                return count;
            } finally {
                readLock.unlock();
            }
        }

        @Override
        public int available() {
            if (!readLock.tryLock()) {
                return 0;
            }
            try {
                return closeStarted.get() || isClosed() || inputEnded ? 0 : appIn.remaining();
            } finally {
                readLock.unlock();
            }
        }

        @Override
        public void close() throws IOException {
            HiTlsSocket.this.close();
        }
    }

    private final class AppOutputStream extends OutputStream {
        @Override
        public void write(int value) throws IOException {
            write(new byte[] {(byte) value}, 0, 1);
        }

        @Override
        public void write(byte[] buffer, int offset, int length) throws IOException {
            if (buffer == null) {
                throw new NullPointerException("buffer");
            }
            if (offset < 0 || length < 0 || length > buffer.length - offset) {
                throw new IndexOutOfBoundsException();
            }
            startHandshake();
            writeLock.lock();
            try {
                if (HiTlsSocket.this.isClosed()) {
                    throw new SocketException("Socket is closed");
                }
                ByteBuffer source = ByteBuffer.wrap(buffer, offset, length);
                while (source.hasRemaining()) {
                    Buffers.clear(netOut);
                    SSLEngineResult result = engine.wrap(source, netOut);
                    Buffers.flip(netOut);
                    if (netOut.hasRemaining()) {
                        socketOut.write(netOut.array(), netOut.arrayOffset(), netOut.limit());
                    }
                    if (result.getStatus() == Status.CLOSED) {
                        throw new SocketException("Connection has been shut down for writing");
                    }
                    if (result.bytesConsumed() == 0 && result.bytesProduced() == 0) {
                        throw new SSLException("Cannot write application data: " + result.getStatus());
                    }
                }
                socketOut.flush();
            } finally {
                writeLock.unlock();
            }
        }

        @Override
        public void flush() throws IOException {
            OutputStream out = socketOut;
            if (out != null) {
                out.flush();
            }
        }

        @Override
        public void close() throws IOException {
            HiTlsSocket.this.close();
        }
    }

    // ---- close -------------------------------------------------------------------------------

    @Override
    public void close() throws IOException {
        if (!closeStarted.compareAndSet(false, true)) {
            return;
        }
        try {
            // Say goodbye unless another thread is stuck in a write; closing the transport frees it.
            if (socketOut != null && writeLock.tryLock()) {
                try {
                    engine.closeOutbound();
                    flushEngine();
                } catch (IOException | RuntimeException e) {
                    // the peer may already be gone
                } finally {
                    writeLock.unlock();
                }
            }
        } finally {
            try {
                engine.closeOutbound();
            } catch (RuntimeException e) {
                // The engine rejects close from within its own callbacks; the transport must
                // still be closed below.
            }
            try {
                engine.closeInbound();
            } catch (SSLException | RuntimeException e) {
                // Closing without the peer's close_notify, or from within a callback, is fine
                // here as long as the transport is closed.
            }
            if (underlying == null) {
                super.close();
            } else if (autoClose) {
                underlying.close();
            }
        }
    }

    @Override
    public boolean isClosed() {
        // Socket.close() on JDK 8 through 17 calls isClosed() before it closes the transport.
        return underlying == null ? super.isClosed() : closeStarted.get() || underlying.isClosed();
    }

    @Override
    public void shutdownInput() throws IOException {
        // A blocked reader can see EOF before the transport call returns.
        synchronized (inputShutdownLock) {
            checkConnected();
            if (underlying != null) {
                underlying.shutdownInput();
            } else {
                super.shutdownInput();
            }
            inputEnded = true;
        }
        readLock.lock();
        try {
            Buffers.limit(appIn, 0);
            try {
                engine.closeInbound();
            } catch (SSLException e) {
                // the application decided to stop reading
            }
        } finally {
            readLock.unlock();
        }
    }

    @Override
    public void shutdownOutput() throws IOException {
        writeLock.lock();
        try {
            checkConnected();
            engine.closeOutbound();
            if (socketOut != null) {
                flushEngine();
            }
        } finally {
            writeLock.unlock();
        }
        if (underlying != null) {
            underlying.shutdownOutput();
        } else {
            super.shutdownOutput();
        }
    }

    // ---- SSLSocket configuration -------------------------------------------------------------

    @Override
    public String[] getSupportedCipherSuites() {
        return engine.getSupportedCipherSuites();
    }

    @Override
    public String[] getEnabledCipherSuites() {
        return engine.getEnabledCipherSuites();
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        engine.setEnabledCipherSuites(suites);
    }

    @Override
    public String[] getSupportedProtocols() {
        return engine.getSupportedProtocols();
    }

    @Override
    public String[] getEnabledProtocols() {
        return engine.getEnabledProtocols();
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        engine.setEnabledProtocols(protocols);
    }

    @Override
    public SSLSession getSession() {
        try {
            startHandshake();
        } catch (IOException e) {
            // As the API demands, a failed handshake yields the invalid session below.
        }
        return engine.getSession();
    }

    @Override
    public SSLSession getHandshakeSession() {
        return engine.getHandshakeSession();
    }

    @Override
    public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
        if (listener == null) {
            throw new IllegalArgumentException("listener is null");
        }
        listeners.add(listener);
    }

    @Override
    public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
        if (listener == null) {
            throw new IllegalArgumentException("listener is null");
        }
        if (!listeners.remove(listener)) {
            throw new IllegalArgumentException("listener not registered");
        }
    }

    @Override
    public void setUseClientMode(boolean mode) {
        engine.setUseClientMode(mode);
    }

    @Override
    public boolean getUseClientMode() {
        return engine.getUseClientMode();
    }

    @Override
    public void setNeedClientAuth(boolean need) {
        engine.setNeedClientAuth(need);
    }

    @Override
    public boolean getNeedClientAuth() {
        return engine.getNeedClientAuth();
    }

    @Override
    public void setWantClientAuth(boolean want) {
        engine.setWantClientAuth(want);
    }

    @Override
    public boolean getWantClientAuth() {
        return engine.getWantClientAuth();
    }

    @Override
    public void setEnableSessionCreation(boolean flag) {
        engine.setEnableSessionCreation(flag);
    }

    @Override
    public boolean getEnableSessionCreation() {
        return engine.getEnableSessionCreation();
    }

    @Override
    public SSLParameters getSSLParameters() {
        return engine.getSSLParameters();
    }

    @Override
    public void setSSLParameters(SSLParameters params) {
        engine.setSSLParameters(params);
    }

    // ---- ALPN (Java 9 API, declared without @Override to keep Java 8 source compatibility) ---

    public String getApplicationProtocol() {
        return engine.getApplicationProtocol();
    }

    public String getHandshakeApplicationProtocol() {
        return engine.getHandshakeApplicationProtocol();
    }

    public void setHandshakeApplicationProtocolSelector(BiFunction<SSLSocket, List<String>, String> selector) {
        this.alpnSelector = selector;
        if (selector == null) {
            engine.setSocketApplicationProtocolSelector(null);
        } else {
            engine.setSocketApplicationProtocolSelector(new Function<List<String>, String>() {
                @Override
                public String apply(List<String> protocols) {
                    return selector.apply(HiTlsSocket.this, protocols);
                }
            });
        }
    }

    public BiFunction<SSLSocket, List<String>, String> getHandshakeApplicationProtocolSelector() {
        return alpnSelector;
    }

    // ---- java.net.Socket, forwarded to the transport of a layered socket ---------------------

    @Override
    public void bind(SocketAddress bindpoint) throws IOException {
        if (underlying != null) {
            throw new SocketException("Underlying socket is already connected");
        }
        super.bind(bindpoint);
    }

    @Override
    public InetAddress getInetAddress() {
        return underlying != null ? underlying.getInetAddress() : super.getInetAddress();
    }

    @Override
    public InetAddress getLocalAddress() {
        return underlying != null ? underlying.getLocalAddress() : super.getLocalAddress();
    }

    @Override
    public int getPort() {
        return underlying != null ? underlying.getPort() : super.getPort();
    }

    @Override
    public int getLocalPort() {
        return underlying != null ? underlying.getLocalPort() : super.getLocalPort();
    }

    @Override
    public SocketAddress getRemoteSocketAddress() {
        return underlying != null ? underlying.getRemoteSocketAddress() : super.getRemoteSocketAddress();
    }

    @Override
    public SocketAddress getLocalSocketAddress() {
        return underlying != null ? underlying.getLocalSocketAddress() : super.getLocalSocketAddress();
    }

    @Override
    public SocketChannel getChannel() {
        // Data must go through the TLS streams, never around them.
        return null;
    }

    @Override
    public boolean isConnected() {
        return underlying != null ? underlying.isConnected() : super.isConnected();
    }

    @Override
    public boolean isBound() {
        return underlying != null ? underlying.isBound() : super.isBound();
    }

    @Override
    public boolean isInputShutdown() {
        return underlying != null ? underlying.isInputShutdown() : super.isInputShutdown();
    }

    @Override
    public boolean isOutputShutdown() {
        return underlying != null ? underlying.isOutputShutdown() : super.isOutputShutdown();
    }

    // Socket gained these methods in Java 9. Keep Java 8 builds and call super on direct sockets.
    private Object socketOption(String name, MethodType type, Object... args) throws IOException {
        MethodHandles.Lookup lookup = MethodHandles.lookup();
        try {
            if (underlying != null) {
                return lookup.findVirtual(Socket.class, name, type).bindTo(underlying).invokeWithArguments(args);
            }
            return lookup.findSpecial(Socket.class, name, type, HiTlsSocket.class).bindTo(this)
                .invokeWithArguments(args);
        } catch (IOException | RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException(e);
        }
    }

    public <T> Socket setOption(SocketOption<T> name, T value) throws IOException {
        checkOpen();
        socketOption("setOption", MethodType.methodType(Socket.class, SocketOption.class, Object.class), name, value);
        return this;
    }

    public <T> T getOption(SocketOption<T> name) throws IOException {
        checkOpen();
        MethodType type = MethodType.methodType(Object.class, SocketOption.class);
        return name.type().cast(socketOption("getOption", type, name));
    }

    @SuppressWarnings("unchecked")
    public Set<SocketOption<?>> supportedOptions() {
        try {
            return (Set<SocketOption<?>>) socketOption("supportedOptions", MethodType.methodType(Set.class));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void setTcpNoDelay(boolean on) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setTcpNoDelay(on);
        } else {
            super.setTcpNoDelay(on);
        }
    }

    @Override
    public boolean getTcpNoDelay() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getTcpNoDelay() : super.getTcpNoDelay();
    }

    @Override
    public void setSoLinger(boolean on, int linger) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setSoLinger(on, linger);
        } else {
            super.setSoLinger(on, linger);
        }
    }

    @Override
    public int getSoLinger() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getSoLinger() : super.getSoLinger();
    }

    @Override
    public void sendUrgentData(int data) throws IOException {
        throw new SocketException("Urgent data is not supported on a TLS socket");
    }

    @Override
    public void setOOBInline(boolean on) throws SocketException {
        throw new SocketException("Urgent data is not supported on a TLS socket");
    }

    @Override
    public boolean getOOBInline() throws SocketException {
        checkOpen();
        return false;
    }

    @Override
    public void setSoTimeout(int timeout) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setSoTimeout(timeout);
        } else {
            super.setSoTimeout(timeout);
        }
    }

    @Override
    public int getSoTimeout() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getSoTimeout() : super.getSoTimeout();
    }

    @Override
    public void setSendBufferSize(int size) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setSendBufferSize(size);
        } else {
            super.setSendBufferSize(size);
        }
    }

    @Override
    public int getSendBufferSize() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getSendBufferSize() : super.getSendBufferSize();
    }

    @Override
    public void setReceiveBufferSize(int size) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setReceiveBufferSize(size);
        } else {
            super.setReceiveBufferSize(size);
        }
    }

    @Override
    public int getReceiveBufferSize() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getReceiveBufferSize() : super.getReceiveBufferSize();
    }

    @Override
    public void setKeepAlive(boolean on) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setKeepAlive(on);
        } else {
            super.setKeepAlive(on);
        }
    }

    @Override
    public boolean getKeepAlive() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getKeepAlive() : super.getKeepAlive();
    }

    @Override
    public void setTrafficClass(int trafficClass) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setTrafficClass(trafficClass);
        } else {
            super.setTrafficClass(trafficClass);
        }
    }

    @Override
    public int getTrafficClass() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getTrafficClass() : super.getTrafficClass();
    }

    @Override
    public void setReuseAddress(boolean on) throws SocketException {
        checkOpen();
        if (underlying != null) {
            underlying.setReuseAddress(on);
        } else {
            super.setReuseAddress(on);
        }
    }

    @Override
    public boolean getReuseAddress() throws SocketException {
        checkOpen();
        return underlying != null ? underlying.getReuseAddress() : super.getReuseAddress();
    }

    @Override
    public void setPerformancePreferences(int connectionTime, int latency, int bandwidth) {
        if (closeStarted.get() || isClosed()) {
            return;
        }
        if (underlying != null) {
            underlying.setPerformancePreferences(connectionTime, latency, bandwidth);
        } else {
            super.setPerformancePreferences(connectionTime, latency, bandwidth);
        }
    }

    @Override
    public String toString() {
        return "HiTlsSocket[" + engine.getSession().getProtocol() + ", "
            + (underlying != null ? underlying.toString() : super.toString()) + "]";
    }
}
