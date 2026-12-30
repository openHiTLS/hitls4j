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
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;

import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;

import org.openhitls.crypto.core.TlsNative;

/**
 * Session context of one side (client or server) of an {@code SSLContext}.
 *
 * <p>This context owns the session IDs on the server and the per-peer offers on the client.
 * The native configuration handles encrypted tickets.</p>
 *
 * <p>All methods synchronize on a dedicated lock object rather than the context itself: that
 * lock is also what the cleanup thread takes when it frees state of a context the
 * application has lost, so a handle is never freed while a call that uses it is running.
 * A monitor of the context itself would keep the context reachable, as the cleanup thread
 * would hold a strong reference to it.</p>
 */
final class HiTlsSessionContext implements SSLSessionContext {
    private static final int DEFAULT_CACHE_SIZE = 20480;
    private static final int DEFAULT_TIMEOUT_SECONDS = 86400;
    /** What the native session manager is given when JSSE asks for "no time limit". */
    private static final long UNLIMITED_TIMEOUT_SECONDS = 10L * 365 * 24 * 3600;

    /** Cache entries and in-flight TLS 1.2 offers share one native reference under lock. */
    static final class Resumable {
        final long handle;
        final NativeCleanup.Registration registration;
        private int references = 1;
        private boolean revoked;

        Resumable(long handle, Object lock) {
            this.handle = handle;
            this.registration = NativeCleanup.register(this, handle, TlsNative::sessionFree, lock);
        }

        Resumable retain() {
            references++;
            return this;
        }

        void release() {
            if (--references == 0) {
                registration.cancel();
                TlsNative.sessionFree(handle);
            }
        }
    }

    private final HiTlsFamily family;
    private final boolean server;
    /** The monitor of every method and of the cleanup of a lost context; never of this. */
    private final Object lock = new Object();
    private final Map<ByteBuffer, HiTlsSession> sessionsById = new LinkedHashMap<>();
    private final Map<String, HiTlsSession> sessionsByPeer = new HashMap<>();
    private final Map<ByteBuffer, HiTlsSession> sessionsByTicket = new HashMap<>();
    // Resumption changes eviction order but preserves creation time.
    private final TreeSet<HiTlsSession> byCreation = new TreeSet<>(Comparator
        .comparingLong(HiTlsSession::getCreationTime).thenComparing(s -> ByteBuffer.wrap(s.getId())));

    // Extending the context timeout cannot extend the lifetime encoded in an issued ticket.
    private final TreeSet<HiTlsSession> byTicketExpiry = new TreeSet<>(Comparator
        .comparingLong(HiTlsSession::ticketExpiry).thenComparing(s -> ByteBuffer.wrap(s.getId())));
    private long config;
    /** Frees the configuration if this context is lost without being closed; null without one. */
    private NativeCleanup.Registration configRef;
    private int cacheSize = DEFAULT_CACHE_SIZE;
    private int timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;

    HiTlsSessionContext(HiTlsFamily family, boolean server) {
        this.family = family;
        this.server = server;
    }

    long nativeConfig() throws SSLException {
        // Thread construction can call application code that uses this same context.
        NativeCleanup.prepareWorker();
        synchronized (lock) {
            if (config == 0) {
                long created = TlsNative.configNew(family.datagram, family.tlcp, server);
                try {
                    if (server) {
                        applyTimeout(created, timeoutSeconds);
                    }
                    configRef = NativeCleanup.register(this, created, TlsNative::configFree, lock);
                } catch (SSLException | RuntimeException | Error e) {
                    TlsNative.configFree(created);
                    throw e;
                }
                config = created;
            }
            return config;
        }
    }

    private static void applyTimeout(long target, int seconds) throws SSLException {
        TlsNative.configSetSessionTimeout(target, seconds == 0 ? UNLIMITED_TIMEOUT_SECONDS : seconds);
    }

    // ---- used by the engine ------------------------------------------------------------------

    static String peerKey(String host, int port) {
        if (host == null || host.isEmpty() || port < 0) {
            return null;
        }
        return host.toLowerCase(Locale.ROOT) + ':' + port;
    }

    private static String peerKey(HiTlsSession session) {
        return peerKey(session.getPeerHost(), session.getPeerPort());
    }

    void register(HiTlsSession session, boolean reused) {
        ByteBuffer id = ByteBuffer.wrap(session.getId());
        synchronized (lock) {
            HiTlsSession previous = sessionsById.get(id);
            session.establish(server ? previous : null);
            if (reused && !HiTlsProtocol.is13(session.getProtocol()) && !resume(session, previous)) {
                session.markInvalid();
                release(session);
                return;
            }
            releaseOffer(session);
            if (!id.hasRemaining()) {
                release(session);
                return;
            }
            if (session.expireIfCreatedBy(cutoff(timeoutSeconds))) {
                remove(session);
                return;
            }
            if (server) {
                if (previous != null) {
                    unlink(previous);
                    release(previous);
                }
            } else {
                registerClient(session, previous);
            }
            if (!session.tickets().isEmpty()) {
                byTicketExpiry.add(session);
                for (ByteBuffer ticket : session.tickets()) {
                    sessionsByTicket.put(ticket, session);
                }
            }
            sessionsById.put(id, session);
            byCreation.add(session);
            trim();
        }
    }

    private void registerClient(HiTlsSession session, HiTlsSession previous) {
        if (previous != null) {
            dropClientSession(previous);
        }
        String key = peerKey(session);
        if (key != null) {
            HiTlsSession old = sessionsByPeer.put(key, session);
            if (old != null) {
                dropClientSession(old);
            }
        }
    }

    private void unlink(HiTlsSession session) {
        if (sessionsById.remove(ByteBuffer.wrap(session.getId()), session)) {
            removeIndexes(session);
        }
    }

    private void removeIndexes(HiTlsSession session) {
        byCreation.remove(session);
        if (!session.tickets().isEmpty()) {
            byTicketExpiry.remove(session);
            for (ByteBuffer ticket : session.tickets()) {
                sessionsByTicket.remove(ticket, session);
            }
        }
    }

    private boolean resume(HiTlsSession session, HiTlsSession previous) {
        if (server) {
            if (previous == null || !previous.isValid() || previous.resumable == null) {
                return false;
            }
            session.resumable = previous.resumable;
            previous.resumable = null;
            return true;
        }
        if (session.offered == null || session.offered.revoked) {
            return false;
        }
        session.resumable = session.offered;
        session.offered = null;
        return true;
    }

    private static void releaseOffer(HiTlsSession session) {
        if (session.offered != null) {
            session.offered.release();
            session.offered = null;
        }
    }

    private static void release(HiTlsSession session) {
        releaseOffer(session);
        if (session.resumable != null) {
            session.resumable.release();
            session.resumable = null;
        }
    }

    X509Certificate[] ticketIdentity(ByteBuffer id) {
        synchronized (lock) {
            HiTlsSession issued = sessionsByTicket.get(id);
            return issued == null || !issued.isValid() ? null : issued.localChain();
        }
    }

    long findSession(byte[] id, int[] activeSuites, HiTlsSession pending) {
        synchronized (lock) {
            HiTlsSession cached = sessionsById.get(ByteBuffer.wrap(id));
            // Resuming a (D)TLS 1.2 session ID reuses its original cipher suite.
            if (cached == null || cached.resumable == null || !cached.isValid()
                    || !contains(activeSuites, HiTlsCipherSuite.forName(cached.getCipherSuite()))) {
                return 0;
            }
            pending.setLocalCertificates(cached.localChain());
            // The cache may evict this ID as soon as we release the lock.
            return TlsNative.sessionDup(cached.resumable.handle);
        }
    }

    void discardPending(HiTlsSession session) {
        synchronized (lock) {
            release(session);
        }
    }

    /** A callback can precede publication (TLS 1.2) or deliver a later ticket (TLS 1.3). */
    boolean putResumable(String peerKey, long handle, HiTlsSession session) {
        if ((!server && peerKey == null) || handle == 0 || session == null) {
            return false;
        }
        synchronized (lock) {
            if (session.isEstablished() && (server || sessionsByPeer.get(peerKey) != session || !session.isValid())) {
                return false;
            }
            release(session);
            session.resumable = new Resumable(handle, lock);
            return true;
        }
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
     * @param activeSuites the suite IDs permitted for this connection
     * @param serverName the host name the connection is going to send as server_name, or null
     * @param namedBySession whether the stack takes the server_name of the ClientHello from the
     *                       offered session instead of the connection, which it does if the highest
     *                       version of the connection is below (D)TLS 1.3
     * @param pending the session being negotiated
     * @return the session the offer stems from, or null if nothing was offered
     */
    HiTlsSession offerResumable(long conn, String peerKey, SSLParametersImpl params, int[] activeSuites,
            String serverName, boolean namedBySession, HiTlsSession pending) throws SSLException {
        synchronized (lock) {
            HiTlsSession session = sessionsByPeer.get(peerKey);
            if (session == null || session.resumable == null) {
                return null;
            }
            if (!session.isValid() || !TlsNative.sessionIsResumable(session.resumable.handle)) {
                remove(session);
                return null;
            }
            if (!HiTlsProtocol.contains(params.enabledProtocols, session.getProtocol())
                    || !contains(activeSuites, HiTlsCipherSuite.forName(session.getCipherSuite()))) {
                return null;
            }
            String identification = params.endpointIdentificationAlgorithm;
            if (identification != null && !identification.isEmpty()
                    && !identification.equalsIgnoreCase(session.getIdentificationAlgorithm())) {
                return null;
            }
            String sessionServerName = HiTlsEngine.hostNameOf(session.getRequestedServerNames());
            if (serverName == null ? sessionServerName != null : !serverName.equalsIgnoreCase(sessionServerName)) {
                return null;
            }
            TlsNative.connSetSession(conn, session.resumable.handle);
            if (namedBySession && !sameHostName(serverName, TlsNative.connGetServerName(conn))) {
                // The stack keeps the name with a session only if the server acknowledged it. Offering
                // this one would leave the server_name extension out of the ClientHello.
                TlsNative.connSetSession(conn, 0);
                return null;
            }
            if (!HiTlsProtocol.is13(session.getProtocol())) {
                // No new-session callback on resumption. The cache may change before completion.
                pending.offered = session.resumable.retain();
            }
            return session;
        }
    }

    private static boolean sameHostName(String expected, byte[] actual) {
        if (expected == null || actual == null) {
            return expected == null && actual == null;
        }
        return expected.equalsIgnoreCase(new String(actual, StandardCharsets.US_ASCII));
    }

    private static boolean contains(int[] ids, HiTlsCipherSuite suite) {
        for (int id : ids) {
            if (suite != null && id == suite.id) {
                return true;
            }
        }
        return false;
    }

    private void dropClientSession(HiTlsSession session) {
        unlink(session);
        sessionsByPeer.remove(peerKey(session), session);
        session.markInvalid();
        release(session);
    }

    void remove(HiTlsSession session) {
        synchronized (lock) {
            if (!server) {
                if (session.resumable != null) {
                    session.resumable.revoked = true;
                }
                dropClientSession(session);
                return;
            }
            byte[] id = session.getId();
            HiTlsSession current = sessionsById.remove(ByteBuffer.wrap(id));
            if (current != null) {
                removeIndexes(current);
                current.markInvalid();
                release(current);
            }
            if (session != current) {
                release(session);
            }
        }
    }

    void expireIfNeeded(HiTlsSession session) {
        synchronized (lock) {
            session.expireIfCreatedBy(cutoff(timeoutSeconds));
        }
    }

    private static long cutoff(int seconds) {
        return seconds == 0 ? Long.MIN_VALUE : System.currentTimeMillis() - seconds * 1000L;
    }

    private void trim() {
        expire(cutoff(timeoutSeconds));
        while (cacheSize != 0 && sessionsById.size() > cacheSize) {
            HiTlsSession oldest = sessionsById.values().iterator().next();
            if (server) {
                remove(oldest);
            } else {
                // Capacity eviction leaves offers on other connections usable.
                dropClientSession(oldest);
            }
        }
    }

    private void expire(long cutoff) {
        long now = System.currentTimeMillis();
        while (!byTicketExpiry.isEmpty() && byTicketExpiry.first().ticketExpiry() <= now) {
            remove(byTicketExpiry.first());
        }
        while (!byCreation.isEmpty() && byCreation.first().getCreationTime() <= cutoff) {
            remove(byCreation.first());
        }
    }

    // ---- SSLSessionContext -------------------------------------------------------------------

    @Override
    public SSLSession getSession(byte[] sessionId) {
        if (sessionId == null) {
            throw new NullPointerException("sessionId");
        }
        synchronized (lock) {
            HiTlsSession session = sessionsById.get(ByteBuffer.wrap(sessionId));
            return session != null && session.isValid() ? session : null;
        }
    }

    @Override
    public Enumeration<byte[]> getIds() {
        synchronized (lock) {
            List<byte[]> ids = new ArrayList<>();
            for (HiTlsSession session : new ArrayList<>(sessionsById.values())) {
                if (session.isValid()) {
                    ids.add(session.getId());
                }
            }
            return Collections.enumeration(ids);
        }
    }

    @Override
    public void setSessionTimeout(int seconds) {
        if (seconds < 0) {
            throw new IllegalArgumentException("Session timeout must not be negative");
        }
        synchronized (lock) {
            if (server && config != 0) {
                try {
                    applyTimeout(config, seconds);
                } catch (SSLException e) {
                    throw new IllegalStateException(e);
                }
            }
            // Extending the timeout must not revive sessions that have already expired.
            expire(Math.max(cutoff(timeoutSeconds), cutoff(seconds)));
            timeoutSeconds = seconds;
        }
    }

    @Override
    public int getSessionTimeout() {
        synchronized (lock) {
            return timeoutSeconds;
        }
    }

    @Override
    public void setSessionCacheSize(int size) {
        if (size < 0) {
            throw new IllegalArgumentException("Session cache size must not be negative");
        }
        synchronized (lock) {
            cacheSize = size;
            trim();
        }
    }

    @Override
    public int getSessionCacheSize() {
        synchronized (lock) {
            return cacheSize;
        }
    }
}
