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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;

import org.openhitls.crypto.core.TlsNative;

/**
 * Session context of one side (client or server) of an {@code SSLContext}.
 *
 * <p>It owns the native configuration its connections are created from. A server resumes from
 * the session cache and the tickets kept inside that configuration; a client keeps the native
 * sessions it was handed, indexed by peer, and offers them to later connections.</p>
 */
final class HiTlsSessionContext implements SSLSessionContext {
    private static final int DEFAULT_CACHE_SIZE = 20480;
    private static final int DEFAULT_TIMEOUT_SECONDS = 86400;
    /** What the native session manager is given when JSSE asks for "no time limit". */
    private static final long UNLIMITED_TIMEOUT_SECONDS = 10L * 365 * 24 * 3600;

    /**
     * A native session a client may offer again, together with the session it stems from. It
     * owns its native handle: the handle is registered with {@link NativeCleanup} when the
     * entry is stored, and the registration is cancelled when the handle is released.
     */
    private static final class Resumable {
        final long handle;
        final HiTlsSession session;
        final NativeCleanup.Registration registration;

        Resumable(Object owner, long handle, HiTlsSession session) {
            this.handle = handle;
            this.session = session;
            this.registration = NativeCleanup.register(owner, handle, TlsNative::sessionFree);
        }

        /** Frees the session and takes it off the cleaner. */
        void release() {
            registration.cancel();
            TlsNative.sessionFree(handle);
        }
    }

    private final boolean dtls;
    private final boolean server;
    private final Map<ByteBuffer, HiTlsSession> sessionsById = new LinkedHashMap<>();
    private final Map<String, Resumable> resumableByPeer = new LinkedHashMap<>(16, 0.75f, true);

    private long config;
    /** Frees the configuration if this context is lost without being closed; null without one. */
    private NativeCleanup.Registration configRef;
    private boolean closed;
    private int cacheSize = DEFAULT_CACHE_SIZE;
    private int timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;

    HiTlsSessionContext(boolean dtls, boolean server) {
        this.dtls = dtls;
        this.server = server;
    }

    /** Returns the native configuration for connections of this side, creating it on first use. */
    synchronized long nativeConfig() throws SSLException {
        if (closed) {
            throw new IllegalStateException("SSLContext has been released");
        }
        if (config == 0) {
            long created = TlsNative.configNew(dtls, server);
            try {
                applyLimits(created);
            } catch (SSLException | RuntimeException e) {
                TlsNative.configFree(created);
                throw e;
            }
            config = created;
            configRef = NativeCleanup.register(this, config, TlsNative::configFree);
        }
        return config;
    }

    private void applyLimits(long target) throws SSLException {
        if (!server) {
            return;
        }
        TlsNative.configSetSessionCacheSize(target, cacheSize);
        TlsNative.configSetSessionTimeout(target, timeoutSeconds == 0 ? UNLIMITED_TIMEOUT_SECONDS : timeoutSeconds);
    }

    // ---- used by the engine ------------------------------------------------------------------

    static String peerKey(String host, int port) {
        if (host == null || host.isEmpty() || port < 0) {
            return null;
        }
        return host.toLowerCase(Locale.ROOT) + ':' + port;
    }

    /** Makes an established session visible through {@link #getSession} and {@link #getIds}. */
    synchronized void register(HiTlsSession session) {
        byte[] id = session.getId();
        if (closed || id.length == 0) {
            return;
        }
        sessionsById.put(ByteBuffer.wrap(id), session);
        trim();
    }

    /**
     * Stores a native session for later resumption with the same peer.
     *
     * @return true if the context took ownership of {@code handle}
     */
    synchronized boolean putResumable(String peerKey, long handle, HiTlsSession session) {
        if (closed || peerKey == null || handle == 0 || session == null) {
            return false;
        }
        Resumable old = resumableByPeer.put(peerKey, new Resumable(this, handle, session));
        if (old != null) {
            old.release();
        }
        trim();
        return true;
    }

    /**
     * Offers the session cached for a peer on a new connection. The connection must not have been
     * given its server name yet.
     *
     * <p>A resumed handshake does not show the peer certificate to the trust manager again, so a
     * session is only offered if that would have checked the same things: the connection asks for
     * no endpoint identification or for the one the session went through, and it names the same
     * server.</p>
     *
     * @param serverName the host name the connection is going to send as server_name, or null
     * @param namedBySession whether the stack takes the server_name of the ClientHello from the
     *                       offered session instead of the connection, which it does if the highest
     *                       version of the connection is below (D)TLS 1.3
     * @return the session the offer stems from, or null if nothing was offered
     */
    synchronized HiTlsSession offerResumable(long conn, String peerKey, SSLParametersImpl params,
            String serverName, boolean namedBySession) throws SSLException {
        if (closed || peerKey == null) {
            return null;
        }
        Resumable entry = resumableByPeer.get(peerKey);
        if (entry == null) {
            return null;
        }
        if (!entry.session.isValid() || !TlsNative.sessionIsResumable(entry.handle)) {
            resumableByPeer.remove(peerKey);
            entry.release();
            return null;
        }
        if (!HiTlsProtocol.contains(params.enabledProtocols, entry.session.getProtocol())
                || !contains(params.enabledCipherSuites, entry.session.getCipherSuite())) {
            return null;
        }
        String identification = params.endpointIdentificationAlgorithm;
        if (identification != null && !identification.isEmpty()
                && !identification.equalsIgnoreCase(entry.session.getIdentificationAlgorithm())) {
            return null;
        }
        String sessionServerName = HiTlsEngine.hostNameOf(entry.session.getRequestedServerNames());
        if (serverName == null ? sessionServerName != null : !serverName.equalsIgnoreCase(sessionServerName)) {
            return null;
        }
        TlsNative.connSetSession(conn, entry.handle);
        if (namedBySession && !sameHostName(serverName, TlsNative.connGetServerName(conn))) {
            // The stack keeps the name with a session only if the server acknowledged it. Offering
            // this one would leave the server_name extension out of the ClientHello.
            TlsNative.connSetSession(conn, 0);
            return null;
        }
        return entry.session;
    }

    private static boolean sameHostName(String expected, byte[] actual) {
        if (expected == null || actual == null) {
            return expected == null && actual == null;
        }
        return expected.equalsIgnoreCase(new String(actual, StandardCharsets.US_ASCII));
    }

    private static boolean contains(String[] values, String value) {
        for (String candidate : values) {
            if (candidate.equals(value)) {
                return true;
            }
        }
        return false;
    }

    /** Drops a session that was invalidated. */
    synchronized void remove(HiTlsSession session) {
        // Found by key instead of a scan: a peer that completes handshakes and then breaks the
        // connection would otherwise burn O(sessions) of CPU here under the context lock. Removed
        // by key and identity: a resumed session takes over the id of the session it resumed, so
        // the entry under an id is not necessarily this one.
        byte[] id = session.getId();
        sessionsById.remove(ByteBuffer.wrap(id), session);
        // The peer key is derived again, as at putResumable time: the session carries the host and
        // port the connection was created with, which is where the key came from.
        String key = peerKey(session.getPeerHost(), session.getPeerPort());
        if (key != null) {
            Resumable entry = resumableByPeer.get(key);
            if (entry != null && entry.session == session) {
                resumableByPeer.remove(key);
                entry.release();
            }
        }
        // A server session also lives in the cache inside openHiTLS, indexed by its id; drop it
        // there too, or the peer can still resume it and skip the trust manager. Tickets are not
        // revocable this way: they are encrypted and resolved by openHiTLS on its own.
        if (server && config != 0) {
            TlsNative.configRemoveSession(config, id);
        }
    }

    synchronized boolean isExpired(SSLSession session) {
        return timeoutSeconds != 0
            && System.currentTimeMillis() - session.getCreationTime() > timeoutSeconds * 1000L;
    }

    private void trim() {
        long now = System.currentTimeMillis();

        // Evict expired entries, and entries past the count limit when one is set (a size of 0
        // means "no limit" in JSSE, but the timeout still applies). Both maps iterate
        // oldest-first — by insertion for sessionsById, by last use for resumableByPeer — so the
        // scan stops at the first fresh entry. Creation time is not strictly monotonic with that
        // order (a resumed session keeps the creation time of the session it resumes), so an
        // expired entry may linger behind a fresh one until the head advances past it; every
        // entry is reached eventually, which keeps both maps bounded.
        Iterator<HiTlsSession> sessions = sessionsById.values().iterator();
        while (sessions.hasNext()) {
            HiTlsSession session = sessions.next();
            if (expiredAt(now, session)) {
                sessions.remove();
            } else if (cacheSize != 0 && sessionsById.size() > cacheSize) {
                // Over the count limit: evict the oldest remaining entry.
                sessions.remove();
            } else {
                break;
            }
        }
        Iterator<Resumable> resumables = resumableByPeer.values().iterator();
        while (resumables.hasNext()) {
            Resumable entry = resumables.next();
            if (expiredAt(now, entry.session)) {
                resumables.remove();
                entry.release();
            } else if (cacheSize != 0 && resumableByPeer.size() > cacheSize) {
                resumables.remove();
                entry.release();
            } else {
                break;
            }
        }
    }

    private boolean expiredAt(long now, HiTlsSession session) {
        return timeoutSeconds != 0
            && now - session.getCreationTime() > timeoutSeconds * 1000L;
    }

    // ---- SSLSessionContext -------------------------------------------------------------------

    @Override
    public synchronized SSLSession getSession(byte[] sessionId) {
        if (sessionId == null) {
            throw new NullPointerException("sessionId");
        }
        HiTlsSession session = sessionsById.get(ByteBuffer.wrap(sessionId));
        return session != null && session.isValid() ? session : null;
    }

    @Override
    public synchronized Enumeration<byte[]> getIds() {
        List<byte[]> ids = new ArrayList<>();
        for (HiTlsSession session : new ArrayList<>(sessionsById.values())) {
            if (session.isValid()) {
                ids.add(session.getId());
            }
        }
        return Collections.enumeration(ids);
    }

    @Override
    public synchronized void setSessionTimeout(int seconds) {
        if (seconds < 0) {
            throw new IllegalArgumentException("Session timeout must not be negative");
        }
        timeoutSeconds = seconds;
        trim();
        if (config != 0) {
            try {
                applyLimits(config);
            } catch (SSLException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    @Override
    public synchronized int getSessionTimeout() {
        return timeoutSeconds;
    }

    @Override
    public synchronized void setSessionCacheSize(int size) {
        if (size < 0) {
            throw new IllegalArgumentException("Session cache size must not be negative");
        }
        cacheSize = size;
        trim();
        if (config != 0) {
            try {
                applyLimits(config);
            } catch (SSLException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    @Override
    public synchronized int getSessionCacheSize() {
        return cacheSize;
    }

    /** Releases the native state. Connections created earlier keep their own reference. */
    synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        for (Resumable entry : resumableByPeer.values()) {
            entry.release();
        }
        resumableByPeer.clear();
        sessionsById.clear();
        if (config != 0) {
            if (configRef != null) {
                configRef.cancel();
                configRef = null;
            }
            TlsNative.configFree(config);
            config = 0;
        }
    }
}
