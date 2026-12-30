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

import java.io.ByteArrayInputStream;
import java.nio.ByteBuffer;
import java.nio.ReadOnlyBufferException;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmConstraints;
import java.security.CryptoPrimitive;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateRevokedException;
import java.security.cert.PKIXReason;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Function;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.StandardConstants;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;

import org.openhitls.crypto.core.TlsNative;

/**
 * {@link SSLEngine} on top of an openHiTLS connection.
 *
 * <p>The native connection reads from and writes to memory only. {@code unwrap} hands one TLS or
 * TLCP record (or one DTLS or DTLCP datagram) to the stack; whatever the stack wants to send is
 * queued natively and leaves through {@code wrap}. The engine never blocks and has no delegated
 * tasks: trust and key manager calls run inside {@code wrap}/{@code unwrap}.</p>
 *
 * <p>Renegotiation is not supported. A peer's close_notify is answered with one of our own.</p>
 */
final class HiTlsEngine extends SSLEngine {
    private static final int TLS_HEADER_SIZE = 5;
    private static final int DTLS_HEADER_SIZE = 13;
    /** Shortest record header of DTLS 1.3 (unified header without length). */
    private static final int DTLS13_MIN_HEADER_SIZE = 2;
    private static final int MAX_PLAINTEXT = HiTlsSession.APPLICATION_BUFFER_SIZE;
    private static final int MIN_SEND_FRAGMENT = 512;
    /** RFC 5246 6.2.3: a TLSCiphertext fragment is at most 2^14 + 2048 bytes long. */
    private static final int MAX_TLS_RECORD_BODY = MAX_PLAINTEXT + 2048;
    /** Record expansion assumed while the cipher suite is unknown. */
    private static final int UNKNOWN_SUITE_OVERHEAD = 320;
    /** Bound for loops that let the stack work through input it has buffered. */
    private static final int MAX_NATIVE_ROUNDS = 64;
    private static final int MAX_DATAGRAM_SIZE = 65507;

    private static final SecureRandom SESSION_ID_RANDOM = new SecureRandom();

    private static final String[] SERVER_KEY_TYPES = {"EC", "RSA", "RSASSA-PSS", "EdDSA", "Ed25519", "ML-DSA"};
    /** SM2 keys are EC keys in the JCA. */
    private static final String TLCP_KEY_TYPE = "EC";
    /** The signature scheme of TLCP, sm2sig_sm3, in wire representation. */
    private static final byte[] TLCP_SIGNATURE_SCHEME = {0x07, 0x08};

    /** A certificate chain that was handed to the stack. */
    private static final class Identity {
        final X509Certificate[] chain;
        final byte[] leaf;

        Identity(X509Certificate[] chain, byte[] leaf) {
            this.chain = chain;
            this.leaf = leaf;
        }
    }

    private final HiTlsContextData context;
    private final SSLParametersImpl params;
    private final HiTlsFamily family;
    /** Whether the engine works on datagrams: DTLS and DTLCP. */
    private final boolean dtls;
    private final boolean tlcp;
    private final Object lock = new Object();
    private final NativeCallbacks callbacks = new NativeCallbacks();
    private final List<Identity> identities = new ArrayList<>();

    private volatile String peerHost;
    private volatile int peerPort;
    private HiTlsSocket socket;
    private long conn;
    /** Frees the connection if this engine is lost without being closed; null without one. */
    private NativeCleanup.Registration connRef;
    /**
     * Records that were still queued when both directions closed: they are the peer's to
     * receive, so they are kept in Java memory while the native connection is released
     * early. Each element holds one TLS record or DTLS datagram.
     */
    private final ArrayDeque<byte[]> closeTail = new ArrayDeque<>();
    private boolean modeSet;
    private boolean handshakeStarted;
    private boolean handshakeDone;
    private boolean finishedReported;
    private boolean inboundClosed;
    private boolean outboundClosed;
    private boolean closeNotifyReceived;
    private boolean inNativeCall;
    private AlgorithmConstraints constraints;
    private boolean version13;
    private HiTlsCipherSuite negotiatedSuite;
    private HiTlsSession handshakeSession;
    private HiTlsSession session;
    private HiTlsSession nullSession;
    private HiTlsSession resumedFrom;
    private boolean sessionReused;
    private String peerKey;
    private List<SNIServerName> clientServerNames;
    private Throwable callbackFailure;
    /** The accepted chain of a TLCP peer's signing certificate; null until there is one. */
    private X509Certificate[] peerSigning;
    /** Aliases whose chains a server has installed; null until that has happened. */
    private Set<String> serverAliases;
    private String applicationProtocol;
    private BiFunction<SSLEngine, List<String>, String> engineAlpnSelector;
    private Function<List<String>, String> socketAlpnSelector;

    HiTlsEngine(HiTlsContextData context, SSLParametersImpl params, String peerHost, int peerPort) {
        super(peerHost, peerPort);
        NativeCleanup.drainIfWorkerUnavailable();
        this.context = context;
        this.params = params;
        this.family = context.family;
        this.dtls = family.datagram;
        this.tlcp = family.tlcp;
        this.peerHost = peerHost;
        this.peerPort = peerPort;
    }

    @Override
    public String getPeerHost() {
        return peerHost;
    }

    @Override
    public int getPeerPort() {
        return peerPort;
    }

    // ---- wiring for HiTlsSocket --------------------------------------------------------------

    /** Sets the peer once a socket knows whom it is connected to. */
    void setPeer(String host, int port) {
        synchronized (lock) {
            if (!handshakeStarted) {
                this.peerHost = host;
                this.peerPort = port;
            }
        }
    }

    /** Returns whether the initial handshake has completed successfully. */
    boolean isHandshakeFinished() {
        synchronized (lock) {
            return handshakeDone && session != null;
        }
    }

    /** Socket handshakes commit only after the final flight reaches the transport. */
    void finishSocketHandshake() throws SSLException {
        synchronized (lock) {
            if (!handshakeDone || session == null || inboundClosed || outboundClosed) {
                throw new SSLHandshakeException("The handshake did not complete");
            }
            publishSession();
        }
    }

    void abortSocketHandshake(Throwable failure) {
        synchronized (lock) {
            HiTlsSession pending = session != null ? session : handshakeSession;
            session = null;
            handshakeDone = false;
            terminate(failure, pending);
        }
    }

    /** Makes trust and key managers see the socket instead of this engine. */
    void setSocket(HiTlsSocket socket) {
        synchronized (lock) {
            this.socket = socket;
        }
    }

    void setSocketApplicationProtocolSelector(Function<List<String>, String> selector) {
        synchronized (lock) {
            this.socketAlpnSelector = selector;
        }
    }

    /** Marks the client/server mode as decided without changing it. */
    void confirmMode() {
        synchronized (lock) {
            modeSet = true;
        }
    }

    // ---- configuration -----------------------------------------------------------------------

    @Override
    public String[] getSupportedCipherSuites() {
        // A disabled suite drops out of the supported list, as in SunJSSE; a disabled protocol or named group does not.
        return DisabledAlgorithms.withoutDisabledSuites(HiTlsCipherSuite.supportedNames(family));
    }

    @Override
    public String[] getEnabledCipherSuites() {
        synchronized (lock) {
            return params.enabledCipherSuites.clone();
        }
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        synchronized (lock) {
            params.setEnabledCipherSuites(suites);
        }
    }

    @Override
    public String[] getSupportedProtocols() {
        return HiTlsProtocol.supported(family);
    }

    @Override
    public String[] getEnabledProtocols() {
        synchronized (lock) {
            return params.enabledProtocols.clone();
        }
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        synchronized (lock) {
            params.setEnabledProtocols(protocols);
        }
    }

    @Override
    public void setUseClientMode(boolean mode) {
        synchronized (lock) {
            if (handshakeStarted) {
                throw new IllegalArgumentException("Cannot change mode after handshaking has begun");
            }
            params.clientMode = mode;
            modeSet = true;
        }
    }

    @Override
    public boolean getUseClientMode() {
        synchronized (lock) {
            return params.clientMode;
        }
    }

    @Override
    public void setNeedClientAuth(boolean need) {
        synchronized (lock) {
            params.setNeedClientAuth(need);
        }
    }

    @Override
    public boolean getNeedClientAuth() {
        synchronized (lock) {
            return params.needClientAuth;
        }
    }

    @Override
    public void setWantClientAuth(boolean want) {
        synchronized (lock) {
            params.setWantClientAuth(want);
        }
    }

    @Override
    public boolean getWantClientAuth() {
        synchronized (lock) {
            return params.wantClientAuth;
        }
    }

    @Override
    public void setEnableSessionCreation(boolean flag) {
        synchronized (lock) {
            params.enableSessionCreation = flag;
        }
    }

    @Override
    public boolean getEnableSessionCreation() {
        synchronized (lock) {
            return params.enableSessionCreation;
        }
    }

    @Override
    public SSLParameters getSSLParameters() {
        synchronized (lock) {
            return params.toSSLParameters(params.clientMode ? defaultServerNames() : null);
        }
    }

    @Override
    public void setSSLParameters(SSLParameters sslParameters) {
        if (sslParameters == null) {
            throw new IllegalArgumentException("SSLParameters must not be null");
        }
        synchronized (lock) {
            params.apply(sslParameters);
        }
    }

    // ---- ALPN (Java 9 API, declared without @Override to keep Java 8 source compatibility) ---

    public String getApplicationProtocol() {
        synchronized (lock) {
            return handshakeDone ? applicationProtocol : null;
        }
    }

    public String getHandshakeApplicationProtocol() {
        synchronized (lock) {
            return handshakeSession != null ? applicationProtocol : null;
        }
    }

    public void setHandshakeApplicationProtocolSelector(BiFunction<SSLEngine, List<String>, String> selector) {
        synchronized (lock) {
            this.engineAlpnSelector = selector;
        }
    }

    public BiFunction<SSLEngine, List<String>, String> getHandshakeApplicationProtocolSelector() {
        synchronized (lock) {
            return engineAlpnSelector;
        }
    }

    // ---- sessions ----------------------------------------------------------------------------

    @Override
    public SSLSession getSession() {
        synchronized (lock) {
            if (session != null) {
                return session;
            }
            if (nullSession == null) {
                nullSession = new HiTlsSession(null, getPeerHost(), getPeerPort(), dtls);
            }
            return nullSession;
        }
    }

    @Override
    public SSLSession getHandshakeSession() {
        synchronized (lock) {
            return handshakeStarted && !handshakeDone ? handshakeSession : null;
        }
    }

    // ---- state -------------------------------------------------------------------------------

    @Override
    public Runnable getDelegatedTask() {
        return null;
    }

    @Override
    public HandshakeStatus getHandshakeStatus() {
        synchronized (lock) {
            if (!handshakeStarted) {
                return HandshakeStatus.NOT_HANDSHAKING;
            }
            if (pendingOutbound() > 0 || !closeTail.isEmpty()) {
                return HandshakeStatus.NEED_WRAP;
            }
            if (!handshakeDone && !inboundClosed && !outboundClosed) {
                return HandshakeStatus.NEED_UNWRAP;
            }
            return HandshakeStatus.NOT_HANDSHAKING;
        }
    }

    /** Handshake status for the result of an operation; reports FINISHED exactly once. */
    private HandshakeStatus statusAfterOperation() {
        if (!handshakeStarted) {
            return HandshakeStatus.NOT_HANDSHAKING;
        }
        if (pendingOutbound() > 0 || !closeTail.isEmpty()) {
            return HandshakeStatus.NEED_WRAP;
        }
        if (!handshakeDone) {
            return inboundClosed || outboundClosed ? HandshakeStatus.NOT_HANDSHAKING : HandshakeStatus.NEED_UNWRAP;
        }
        if (!finishedReported) {
            finishedReported = true;
            return HandshakeStatus.FINISHED;
        }
        return HandshakeStatus.NOT_HANDSHAKING;
    }

    @Override
    public boolean isInboundDone() {
        synchronized (lock) {
            return inboundClosed;
        }
    }

    @Override
    public boolean isOutboundDone() {
        synchronized (lock) {
            return outboundClosed && pendingOutbound() == 0 && closeTail.isEmpty();
        }
    }

    private int pendingOutbound() {
        return conn == 0 ? 0 : TlsNative.connPendingOutbound(conn);
    }

    private boolean hasBufferedInbound() {
        return conn != 0 && TlsNative.connHasBufferedInbound(conn);
    }

    private void requireUsable() {
        if (!modeSet) {
            throw new IllegalStateException("Client/server mode has not been set");
        }
        if (inNativeCall) {
            throw new IllegalStateException("The engine cannot be used from within one of its own callbacks");
        }
    }

    // ---- handshake ---------------------------------------------------------------------------

    @Override
    public void beginHandshake() throws SSLException {
        synchronized (lock) {
            requireUsable();
            if (handshakeStarted) {
                // The initial handshake is running or done, and there is no renegotiation.
                return;
            }
            if (inboundClosed || outboundClosed) {
                throw new SSLException("Engine has already been closed");
            }
            beginHandshakeLocked();
        }
    }

    private void beginHandshakeLocked() throws SSLException {
        handshakeStarted = true;
        try {
            constraints = params.algorithmConstraints;
            // Constraint callbacks can call back into this engine, just like native upcalls.
            inNativeCall = true;
            try {
                createConnection();
            } finally {
                inNativeCall = false;
                // An allocation or registration Error can escape before there is a connection.
                if (conn == 0) {
                    inboundClosed = true;
                    outboundClosed = true;
                }
            }
            // Lets a client queue its ClientHello; a server just reports that it needs input.
            if (TlsNative.status(nativeHandshake(null, 0)) == TlsNative.STATUS_OK) {
                handshakeCompleted();
            }
        } catch (SSLException | RuntimeException e) {
            throw fail(e);
        }
    }

    private boolean permits(String name) {
        return constraints == null || constraints.permits(Collections.singleton(CryptoPrimitive.KEY_AGREEMENT),
            name, null);
    }

    private boolean enabled(String protocol) {
        return HiTlsProtocol.contains(params.enabledProtocols, protocol) && permits(protocol);
    }

    private void createConnection() throws SSLException {
        byte[] groups = null;
        boolean enabled13 = false;
        // For TLCP and DTLCP: their only version.
        boolean enabled12;
        if (tlcp) {
            if (HiTlsNamedGroup.permittedForTlcp(params.namedGroups, constraints).length == 0) {
                throw new SSLHandshakeException("The SM2 curve is not enabled (SSLParameters.setNamedGroups,"
                    + " jdk.tls.disabledAlgorithms, AlgorithmConstraints)");
            }
            enabled12 = enabled(dtls ? HiTlsProtocol.DTLCP11 : HiTlsProtocol.TLCP11);
        } else {
            String[] activeGroups = HiTlsNamedGroup.permitted(params.namedGroups, dtls, constraints);
            groups = HiTlsNamedGroup.encode(activeGroups, dtls);
            if (groups == null) {
                throw new SSLHandshakeException("No supported named group is enabled (SSLParameters.setNamedGroups,"
                    + " system property " + HiTlsNamedGroup.PROPERTY + ", jdk.tls.disabledAlgorithms,"
                    + " AlgorithmConstraints)");
            }
            // All supported (D)TLS 1.2 suites use ECDHE. Version 1.3 can also use non-EC groups.
            enabled13 = enabled(dtls ? HiTlsProtocol.DTLS13 : HiTlsProtocol.TLS13)
                && HiTlsNamedGroup.anyFor13(activeGroups, dtls);
            enabled12 = enabled(dtls ? HiTlsProtocol.DTLS12 : HiTlsProtocol.TLS12)
                && HiTlsNamedGroup.anyFor12(activeGroups, dtls);
        }
        boolean suites13 = false;
        boolean suites12 = false;
        int maxOverhead = 0;
        DisabledAlgorithms.Parsed policy = DisabledAlgorithms.currentParsed();
        int[] ids = new int[params.enabledCipherSuites.length];
        int count = 0;
        for (String name : params.enabledCipherSuites) {
            HiTlsCipherSuite suite = HiTlsCipherSuite.forName(name);
            if (suite == null || !(suite.tls13 ? enabled13 : enabled12)
                    || policy.disablesSuite(name) || !permits(name)) {
                continue;
            }
            if (suite.tls13) {
                suites13 = true;
            } else {
                suites12 = true;
            }
            maxOverhead = Math.max(maxOverhead, suite.maxOverhead);
            ids[count++] = suite.id;
        }
        if (count == 0) {
            throw new SSLHandshakeException("No appropriate protocol (every enabled cipher suite is"
                + " ruled out by the enabled protocols, named groups, provider policy, jdk.tls.disabledAlgorithms"
                + " or AlgorithmConstraints)");
        }
        HiTlsSignatureScheme.Selection schemes = policy.signatureSchemes(constraints);
        if (tlcp && !schemes.permitsSm2()) {
            throw new SSLHandshakeException("SM3withSM2 signatures are ruled out by jdk.tls.disabledAlgorithms"
                + " or AlgorithmConstraints");
        }
        boolean client = params.clientMode;
        HiTlsSessionContext sessions = client ? context.clientSessionContext : context.serverSessionContext;
        long created = TlsNative.connNew(sessions.nativeConfig(), client, dtls, tlcp, suites13);
        // The cleanup thread frees under the engine's lock, so a handle is never released
        // while a native call that uses it is running (R-9).
        try {
            connRef = NativeCleanup.register(this, created, TlsNative::connFree, lock);
        } catch (RuntimeException | Error e) {
            TlsNative.connFree(created);
            throw e;
        }
        conn = created;
        handshakeSession = new HiTlsSession(sessions, getPeerHost(), getPeerPort(), dtls);
        handshakeSession.setSignatureSchemes(schemes);
        int[] activeSuites = Arrays.copyOf(ids, count);
        if (tlcp) {
            // The version, the curve and the signature scheme are part of the protocol.
            handshakeSession.setPeerSignatureAlgorithms(TLCP_SIGNATURE_SCHEME);
            TlsNative.connSetCipherSuites(conn, activeSuites, true);
        } else {
            int version13Id = dtls ? TlsNative.VERSION_DTLS13 : TlsNative.VERSION_TLS13;
            int version12Id = dtls ? TlsNative.VERSION_DTLS12 : TlsNative.VERSION_TLS12;
            TlsNative.connSetVersions(conn, suites12 ? version12Id : version13Id,
                suites13 ? version13Id : version12Id);
            TlsNative.connSetCipherSuites(conn, activeSuites, !suites13);
            TlsNative.connSetNamedGroups(conn, groups);
            String[] handshakeSchemes = schemes.handshakeSchemes();
            if (handshakeSchemes != null) {
                TlsNative.connSetSignatureSchemes(conn, handshakeSchemes);
            }
        }

        if (dtls) {
            TlsNative.connSetMtu(conn, Math.min(params.maximumPacketSize, MAX_DATAGRAM_SIZE));
            if (!params.enableRetransmissions) {
                TlsNative.connDisableRetransmissions(conn);
            }
            if (getPeerHost() != null) {
                TlsNative.connSetPeerAddress(conn,
                    (getPeerHost() + ':' + getPeerPort()).getBytes(StandardCharsets.UTF_8));
            }
        } else {
            // Handshake records are fragmented before the cipher suite is known.
            int fragment = params.maximumPacketSize - TLS_HEADER_SIZE - maxOverhead;
            if (fragment < MAX_PLAINTEXT) {
                TlsNative.connSetMaxSendFragment(conn, Math.max(MIN_SEND_FRAGMENT, fragment));
            }
        }

        if (!client) {
            callbacks.activeSuites = activeSuites;
            int mode = params.needClientAuth ? TlsNative.CLIENT_AUTH_REQUIRED
                : params.wantClientAuth ? TlsNative.CLIENT_AUTH_OPTIONAL : TlsNative.CLIENT_AUTH_NONE;
            TlsNative.connSetClientAuth(conn, mode);
            TlsNative.connSetCipherServerPreference(conn, params.useCipherSuitesOrder);
            return;
        }

        clientServerNames = params.serverNames != null ? params.serverNames : defaultServerNames();
        handshakeSession.setRequestedServerNames(clientServerNames);
        String sniHostName = hostNameOf(clientServerNames);
        peerKey = HiTlsSessionContext.peerKey(getPeerHost(), getPeerPort());
        // Comes before the server name is set: the offer looks at the name kept in the session.
        resumedFrom = sessions.offerResumable(conn, peerKey, params, activeSuites, sniHostName, !suites13,
            handshakeSession);
        if (sniHostName != null) {
            TlsNative.connSetServerName(conn, sniHostName.getBytes(StandardCharsets.US_ASCII));
        }
        byte[] alpn = params.encodedApplicationProtocols();
        if (alpn != null) {
            TlsNative.connSetAlpnProtocols(conn, alpn);
        }
        if (resumedFrom == null && !params.enableSessionCreation) {
            throw new SSLHandshakeException("No existing session to resume and session creation is disabled");
        }
    }

    /** The server_name a client sends when the application did not configure one. */
    private List<SNIServerName> defaultServerNames() {
        String host = getPeerHost();
        if (host == null || host.indexOf('.') <= 0 || host.endsWith(".") || HostnameChecker.isIpLiteral(host)) {
            return Collections.emptyList();
        }
        try {
            return Collections.<SNIServerName>singletonList(new SNIHostName(host));
        } catch (IllegalArgumentException e) {
            return Collections.emptyList();
        }
    }

    static String hostNameOf(List<SNIServerName> names) {
        if (names != null) {
            for (SNIServerName name : names) {
                if (name.getType() == StandardConstants.SNI_HOST_NAME) {
                    if (name instanceof SNIHostName) {
                        return ((SNIHostName) name).getAsciiName();
                    }
                    return new String(name.getEncoded(), StandardCharsets.US_ASCII);
                }
            }
        }
        return null;
    }

    private void handshakeCompleted() throws SSLException {
        handshakeDone = true;
        int version = TlsNative.connGetVersion(conn);
        version13 = HiTlsProtocol.is13(version);
        negotiatedSuite = HiTlsCipherSuite.forId(TlsNative.connGetCipherSuite(conn));

        HiTlsSession established = handshakeSession;
        established.setNegotiated(HiTlsProtocol.name(version, family),
            negotiatedSuite != null ? negotiatedSuite.name : HiTlsCipherSuite.NULL_SUITE);
        sessionReused = TlsNative.connIsSessionReused(conn);
        byte[] id = TlsNative.connGetSessionId(conn);
        if (id == null || id.length == 0) {
            // Sessions carried by tickets have no identifier on the wire; JSSE still wants one.
            if (sessionReused && resumedFrom != null) {
                id = resumedFrom.getId();
            } else {
                id = new byte[32];
                SESSION_ID_RANDOM.nextBytes(id);
            }
        }
        established.setId(id);
        if (!established.hasPeerCertificates()) {
            // A resumed handshake does not run the trust manager again.
            byte[][] chain = TlsNative.connGetPeerCertificates(conn);
            if (chain != null) {
                try {
                    X509Certificate[] certificates = decodeChain(chain);
                    established.setPeerCertificates(tlcp
                        ? TlcpCertificates.reported(certificates, usesPeerEncryption()) : certificates);
                } catch (CertificateException e) {
                    throw new SSLHandshakeException("Cannot decode the peer certificate chain: " + e.getMessage());
                }
            }
        }
        if (!sessionReused) {
            Identity local = localIdentity();
            established.setLocalCertificates(local == null ? null : local.chain);
        }
        if (sessionReused && resumedFrom != null) {
            established.inheritFrom(resumedFrom);
        }
        if (sessionReused && constraints != null) {
            inNativeCall = true;
            try {
                established.checkConstraints(constraints, context.trustManager.getAcceptedIssuers());
            } catch (CertificateException e) {
                SSLHandshakeException failure = new SSLHandshakeException(e.getMessage());
                failure.initCause(e);
                throw failure;
            } finally {
                inNativeCall = false;
            }
        }
        if (!sessionReused && !params.enableSessionCreation) {
            throw new SSLHandshakeException("Session creation is disabled and no session could be resumed");
        }
        if (!params.clientMode && params.needClientAuth && !established.hasPeerCertificates()) {
            // The stack enforces this for a full handshake; a resumed session must not get around it.
            throw new SSLHandshakeException("Client authentication is required but the session has no client"
                + " certificate");
        }
        if (applicationProtocol == null) {
            byte[] alpn = TlsNative.connGetAlpnSelected(conn);
            applicationProtocol = alpn == null ? "" : new String(alpn, StandardCharsets.ISO_8859_1);
        }
        session = established;
        handshakeSession = null;
        if (socket == null) {
            publishSession();
        }
    }

    /** Whether the key exchange of a TLCP connection used the encryption certificate of the peer. */
    private boolean usesPeerEncryption() {
        return params.clientMode || (negotiatedSuite != null && negotiatedSuite.clientPair);
    }

    private void publishSession() {
        HiTlsSessionContext sessions = params.clientMode ? context.clientSessionContext : context.serverSessionContext;
        sessions.register(session, sessionReused);
    }

    /** Works out which of the installed chains the stack ended up using. */
    private Identity localIdentity() {
        if (identities.isEmpty()) {
            return null;
        }
        // A client may send an empty Certificate even after installing an alias.
        if (!params.clientMode && identities.size() == 1) {
            return identities.get(0);
        }
        byte[] leaf = TlsNative.connGetLocalCertificate(conn);
        if (leaf != null) {
            for (Identity identity : identities) {
                if (Arrays.equals(identity.leaf, leaf)) {
                    return identity;
                }
            }
        }
        return null;
    }

    /**
     * Feeds handshake input to the stack and lets it work through anything it buffered.
     *
     * @return the number of bytes of {@code src} that were taken
     */
    private int handshakeWithInput(ByteBuffer src, int length) throws SSLException {
        int rounds = 0;
        long result;
        int status;
        int consumed;
        do {
            result = nativeHandshake(src, length);
            status = TlsNative.status(result);
            consumed = TlsNative.consumed(result);
        } while (status == TlsNative.STATUS_WANT_READ && consumed == 0 && pendingOutbound() == 0
            && hasBufferedInbound() && ++rounds < MAX_NATIVE_ROUNDS);
        int taken = consumed;
        Buffers.advance(src, taken);

        while (status == TlsNative.STATUS_WANT_READ && pendingOutbound() == 0 && hasBufferedInbound()
            && ++rounds < MAX_NATIVE_ROUNDS) {
            status = TlsNative.status(nativeHandshake(null, 0));
        }
        if (status == TlsNative.STATUS_OK) {
            handshakeCompleted();
        } else if (status == TlsNative.STATUS_CLOSED) {
            peerClosed();
        } else if (taken == 0 && pendingOutbound() == 0) {
            throw new SSLException("The handshake made no progress");
        }
        return taken;
    }

    // ---- unwrap ------------------------------------------------------------------------------

    @Override
    public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) throws SSLException {
        if (src == null || dsts == null) {
            throw new IllegalArgumentException("src and dsts must not be null");
        }
        if (offset < 0 || length < 0 || offset > dsts.length - length) {
            throw new IndexOutOfBoundsException("offset: " + offset + ", length: " + length);
        }
        for (int i = offset; i < offset + length; i++) {
            if (dsts[i] == null) {
                throw new IllegalArgumentException("dsts[" + i + "] is null");
            }
            if (dsts[i].isReadOnly()) {
                throw new ReadOnlyBufferException();
            }
        }
        synchronized (lock) {
            requireUsable();
            if (inboundClosed) {
                return new SSLEngineResult(Status.CLOSED, getHandshakeStatus(), 0, 0);
            }
            if (!handshakeStarted) {
                beginHandshakeLocked();
            }
            try {
                return unwrapLocked(src, dsts, offset, length);
            } catch (SSLException | RuntimeException e) {
                throw fail(e);
            }
        }
    }

    private SSLEngineResult unwrapLocked(ByteBuffer src, ByteBuffer[] dsts, int offset, int length)
            throws SSLException {
        int consumed = 0;
        if (!handshakeDone) {
            if (pendingOutbound() > 0) {
                return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, 0, 0);
            }
            int inputLength = inputLength(src);
            if (inputLength == 0) {
                return new SSLEngineResult(Status.BUFFER_UNDERFLOW, HandshakeStatus.NEED_UNWRAP, 0, 0);
            }
            consumed = handshakeWithInput(src, inputLength);
            if (inboundClosed) {
                return new SSLEngineResult(Status.CLOSED, statusAfterOperation(), consumed, 0);
            }
            if (!handshakeDone || consumed == 0 || !hasBufferedInbound() || remaining(dsts, offset, length) == 0) {
                if (handshakeDone && consumed == 0) {
                    // The stack finished without looking at the input: treat it as application data.
                    return readApplicationData(src, dsts, offset, length, 0);
                }
                return new SSLEngineResult(Status.OK, statusAfterOperation(), consumed, 0);
            }
            // The datagram that completed the handshake also carries application data.
        }
        return readApplicationData(src, dsts, offset, length, consumed);
    }

    /**
     * Delivers application data.
     *
     * @param consumed input bytes this unwrap call has already handed to the stack; if non-zero
     *                 only data buffered by the stack is delivered
     */
    private SSLEngineResult readApplicationData(ByteBuffer src, ByteBuffer[] dsts, int offset, int length,
            int consumed) throws SSLException {
        int capacity = remaining(dsts, offset, length);
        int inputLength = 0;
        if (consumed == 0 && !hasBufferedInbound()) {
            inputLength = inputLength(src);
            if (inputLength == 0) {
                return new SSLEngineResult(Status.BUFFER_UNDERFLOW, getHandshakeStatus(), 0, 0);
            }
            if (capacity < plaintextBound(inputLength)) {
                return new SSLEngineResult(Status.BUFFER_OVERFLOW, getHandshakeStatus(), 0, 0);
            }
        } else if (capacity == 0) {
            return new SSLEngineResult(consumed == 0 ? Status.BUFFER_OVERFLOW : Status.OK,
                consumed == 0 ? getHandshakeStatus() : statusAfterOperation(), consumed, 0);
        }

        int totalConsumed = consumed;
        int produced = 0;
        int index = offset;
        int end = offset + length;
        int status = TlsNative.STATUS_WANT_READ;
        int stalled = 0;
        do {
            while (index < end && !dsts[index].hasRemaining()) {
                index++;
            }
            if (index == end) {
                // No room left; the stack keeps the rest for the next call.
                break;
            }
            ByteBuffer dst = dsts[index];
            long result = nativeRead(src, inputLength, dst);
            if (inputLength > 0) {
                int taken = TlsNative.consumed(result);
                Buffers.advance(src, taken);
                totalConsumed += taken;
                inputLength = 0;
            }
            int read = TlsNative.produced(result);
            Buffers.advance(dst, read);
            produced += read;
            stalled = read == 0 ? stalled + 1 : 0;
            status = TlsNative.status(result);
        } while (status != TlsNative.STATUS_CLOSED && hasBufferedInbound() && stalled < MAX_NATIVE_ROUNDS);

        if (status == TlsNative.STATUS_CLOSED) {
            peerClosed();
        }
        return new SSLEngineResult(inboundClosed ? Status.CLOSED : Status.OK, statusAfterOperation(),
            totalConsumed, produced);
    }

    /**
     * Returns how many bytes of {@code src} form the next unit of input: a complete TLS record or
     * the whole DTLS datagram. Returns 0 if more data is needed.
     */
    private int inputLength(ByteBuffer src) throws SSLException {
        int available = src.remaining();
        if (dtls) {
            return available;
        }
        int recordLength = recordLength(src);
        return available >= recordLength ? recordLength : 0;
    }

    /** Returns the header size until the header is complete, then the full size of a stream record. */
    int recordLength(ByteBuffer src) throws SSLException {
        if (src.remaining() < TLS_HEADER_SIZE) {
            return TLS_HEADER_SIZE;
        }
        int position = src.position();
        int type = src.get(position) & 0xff;
        int major = src.get(position + 1) & 0xff;
        // TLCP has the major version 1. A TLS peer is let through as well: the stack turns it down with
        // an alert, or reads the one the peer sends.
        boolean known = major == 3 || (tlcp && major == 1);
        int bodyLength = ((src.get(position + 3) & 0xff) << 8) | (src.get(position + 4) & 0xff);
        if (type < 20 || type > 24 || !known) {
            throw new SSLException("Unrecognized " + family + " record, plaintext connection?");
        }
        if (bodyLength > MAX_TLS_RECORD_BODY) {
            throw new SSLException(family + " record is too long: " + bodyLength);
        }
        return TLS_HEADER_SIZE + bodyLength;
    }

    /** Upper bound of the plaintext carried by input of the given length; at least 1. */
    private int plaintextBound(int inputLength) {
        int header = !dtls ? TLS_HEADER_SIZE : version13 ? DTLS13_MIN_HEADER_SIZE : DTLS_HEADER_SIZE;
        int overhead = negotiatedSuite != null ? negotiatedSuite.minOverhead : 0;
        return Math.max(1, Math.min(inputLength - header - overhead, MAX_PLAINTEXT));
    }

    /** The peer sent close_notify: stop reading and answer with our own. */
    private void peerClosed() {
        closeNotifyReceived = true;
        inboundClosed = true;
        if (!outboundClosed) {
            outboundClosed = true;
            try {
                nativeShutdown();
            } catch (SSLException | RuntimeException e) {
                // Nothing more can be sent on this connection.
            }
        }
        // The close_notify has been received (and our answer queued above for the case the peer
        // closed first). Once nothing is left to send, the native connection can be released
        // here instead of being left to the cleaner.
        releaseIfDone();
    }

    // ---- wrap --------------------------------------------------------------------------------

    @Override
    public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) throws SSLException {
        if (srcs == null || dst == null) {
            throw new IllegalArgumentException("srcs and dst must not be null");
        }
        if (offset < 0 || length < 0 || offset > srcs.length - length) {
            throw new IndexOutOfBoundsException("offset: " + offset + ", length: " + length);
        }
        for (int i = offset; i < offset + length; i++) {
            if (srcs[i] == null) {
                throw new IllegalArgumentException("srcs[" + i + "] is null");
            }
        }
        if (dst.isReadOnly()) {
            throw new ReadOnlyBufferException();
        }
        synchronized (lock) {
            requireUsable();
            if (!handshakeStarted) {
                if (inboundClosed || outboundClosed) {
                    return new SSLEngineResult(Status.CLOSED, HandshakeStatus.NOT_HANDSHAKING, 0, 0);
                }
                beginHandshakeLocked();
            }
            try {
                return wrapLocked(srcs, offset, length, dst);
            } catch (SSLException | RuntimeException e) {
                throw fail(e);
            }
        }
    }

    private SSLEngineResult wrapLocked(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst)
            throws SSLException {
        // Whatever the stack has queued goes out before anything else.
        if (pendingOutbound() > 0 || !closeTail.isEmpty()) {
            return flushOutbound(dst, 0);
        }
        if (outboundClosed) {
            releaseIfDone();
            return new SSLEngineResult(Status.CLOSED, statusAfterOperation(), 0, 0);
        }
        if (!handshakeDone) {
            // Nothing to send: the peer has to move, unless a DTLS flight is due for retransmission.
            if (dtls && params.enableRetransmissions && !inboundClosed && nativeDtlsTimeout()
                    && pendingOutbound() > 0) {
                return flushOutbound(dst, 0);
            }
            return new SSLEngineResult(Status.OK, statusAfterOperation(), 0, 0);
        }

        int available = remaining(srcs, offset, length);
        if (available == 0) {
            return new SSLEngineResult(Status.OK, statusAfterOperation(), 0, 0);
        }
        int limit = TlsNative.connGetMaxWriteSize(conn);
        if (limit <= 0 || limit > MAX_PLAINTEXT) {
            limit = MAX_PLAINTEXT;
        }
        int expansion = (dtls ? DTLS_HEADER_SIZE : TLS_HEADER_SIZE)
            + (negotiatedSuite != null ? negotiatedSuite.maxOverhead : UNKNOWN_SUITE_OVERHEAD);
        if (!dtls) {
            limit = Math.min(limit, Math.max(1, params.maximumPacketSize - expansion));
        }
        int chunk = Math.min(available, limit);
        if (dst.remaining() < chunk + expansion) {
            return new SSLEngineResult(Status.BUFFER_OVERFLOW, getHandshakeStatus(), 0, 0);
        }

        int first = offset;
        while (!srcs[first].hasRemaining()) {
            first++;
        }
        long result;
        if (srcs[first].remaining() >= chunk) {
            result = nativeWrite(srcs[first], chunk);
        } else {
            // One record is filled from several source buffers.
            byte[] gathered = new byte[chunk];
            int filled = 0;
            for (int i = first; filled < chunk; i++) {
                ByteBuffer view = srcs[i].duplicate();
                int part = Math.min(view.remaining(), chunk - filled);
                view.get(gathered, filled, part);
                filled += part;
            }
            try {
                result = nativeWrite(ByteBuffer.wrap(gathered), chunk);
            } finally {
                Arrays.fill(gathered, (byte) 0);
            }
        }
        int status = TlsNative.status(result);
        int consumed = status == TlsNative.STATUS_OK ? TlsNative.consumed(result) : 0;
        for (int i = first, left = consumed; left > 0; i++) {
            int part = Math.min(srcs[i].remaining(), left);
            Buffers.advance(srcs[i], part);
            left -= part;
        }
        if (status == TlsNative.STATUS_CLOSED) {
            outboundClosed = true;
        }
        if (pendingOutbound() == 0) {
            return new SSLEngineResult(isOutboundDone() ? Status.CLOSED : Status.OK, statusAfterOperation(),
                consumed, 0);
        }
        return flushOutbound(dst, consumed);
    }

    /** Moves complete TLS records or one DTLS datagram to {@code dst}. */
    private SSLEngineResult flushOutbound(ByteBuffer dst, int consumed) {
        if (!closeTail.isEmpty()) {
            // The native connection is already gone; what it had queued is in Java now.
            return flushCloseTail(dst, consumed);
        }
        int produced;
        if (dst.isDirect()) {
            produced = TlsNative.connDrainOutbound(conn, dst, null, dst.position(), dst.remaining());
        } else {
            produced = TlsNative.connDrainOutbound(conn, null, dst.array(), dst.arrayOffset() + dst.position(),
                dst.remaining());
        }
        if (produced <= 0) {
            return new SSLEngineResult(consumed == 0 ? Status.BUFFER_OVERFLOW : Status.OK,
                HandshakeStatus.NEED_WRAP, consumed, 0);
        }
        Buffers.advance(dst, produced);
        boolean done = outboundClosed && pendingOutbound() == 0;
        HandshakeStatus handshakeStatus = statusAfterOperation();
        if (done) {
            releaseIfDone();
        }
        return new SSLEngineResult(done ? Status.CLOSED : Status.OK, handshakeStatus, consumed, produced);
    }

    /** Moves one queued record or datagram after the native connection has been released. */
    private SSLEngineResult flushCloseTail(ByteBuffer dst, int consumed) {
        byte[] head = closeTail.peekFirst();
        if (dst.remaining() < head.length) {
            return new SSLEngineResult(consumed == 0 ? Status.BUFFER_OVERFLOW : Status.OK,
                HandshakeStatus.NEED_WRAP, consumed, 0);
        }
        dst.put(head);
        closeTail.pollFirst();
        boolean done = closeTail.isEmpty();
        return new SSLEngineResult(done ? Status.CLOSED : Status.OK,
            done ? statusAfterOperation() : HandshakeStatus.NEED_WRAP, consumed, head.length);
    }

    // ---- close -------------------------------------------------------------------------------

    @Override
    public void closeOutbound() {
        synchronized (lock) {
            if (inNativeCall) {
                throw new IllegalStateException("The engine cannot be closed from within one of its own callbacks");
            }
            if (outboundClosed) {
                return;
            }
            outboundClosed = true;
            if (!handshakeStarted || !handshakeDone) {
                // An unfinished handshake cannot be continued once our side is closed.
                inboundClosed = true;
            }
            if (conn != 0) {
                try {
                    nativeShutdown();
                } catch (SSLException | RuntimeException e) {
                    // The connection is already broken; there is nothing to tell the peer.
                }
            }
            releaseIfDone();
        }
    }

    @Override
    public void closeInbound() throws SSLException {
        synchronized (lock) {
            if (inNativeCall) {
                throw new IllegalStateException("The engine cannot be closed from within one of its own callbacks");
            }
            if (inboundClosed) {
                return;
            }
            inboundClosed = true;
            boolean truncated = handshakeStarted && !closeNotifyReceived;
            releaseIfDone();
            if (truncated) {
                throw new SSLException("closing inbound before receiving peer's close_notify");
            }
        }
    }

    /** Moves the engine to its terminal state after a fatal error and returns what to throw. */
    private SSLException fail(Throwable error) {
        SSLException failure = connectionFailure(error);
        HiTlsSession invalid = session != null ? session : resumedFrom;
        terminate(failure, invalid);
        return failure;
    }

    private void terminate(Throwable failure, HiTlsSession invalid) {
        inboundClosed = true;
        outboundClosed = true;
        try {
            if (invalid != null) {
                invalid.invalidate();
            }
        } catch (RuntimeException cleanup) {
            failure.addSuppressed(cleanup);
        } finally {
            // A queued fatal alert stays available to wrap() after release.
            releaseIfDone();
        }
    }

    private SSLException connectionFailure(Throwable error) {
        Throwable cause = callbackFailure;
        callbackFailure = null;
        if (cause != null && cause != error) {
            String message = cause.getMessage() != null ? cause.getMessage() : cause.toString();
            SSLException wrapped = handshakeDone ? new SSLException(message) : new SSLHandshakeException(message);
            wrapped.initCause(cause);
            if (error != null) {
                wrapped.addSuppressed(error);
            }
            return wrapped;
        }
        if (error instanceof SSLException) {
            return (SSLException) error;
        }
        SSLException wrapped = new SSLException(String.valueOf(error.getMessage()));
        wrapped.initCause(error);
        return wrapped;
    }

    private void releaseIfDone() {
        if (inboundClosed) {
            HiTlsSession pending = handshakeSession != null ? handshakeSession : session;
            handshakeSession = null;
            if (pending != null && !pending.isEstablished()) {
                HiTlsSessionContext sessions = params.clientMode
                    ? context.clientSessionContext : context.serverSessionContext;
                sessions.discardPending(pending);
            }
        }
        if (conn == 0 || inNativeCall || !inboundClosed || !outboundClosed) {
            return;
        }
        // Whatever is still queued is the peer's to receive: our close_notify, or the fatal
        // alert of a connection that failed. It is moved to Java memory here, so that the
        // native connection is released now — not when the engine is collected — and wrap()
        // serves the rest from there.
        for (int length = pendingOutbound(); length > 0; length = pendingOutbound()) {
            byte[] record = new byte[length];
            int taken = TlsNative.connDrainOutbound(conn, null, record, 0, length);
            if (taken <= 0) {
                // The queue cannot be drained after all; the connection stays until it can be.
                return;
            }
            closeTail.add(taken == length ? record : Arrays.copyOf(record, taken));
        }
        freeConnection();
    }

    /** Releases the native connection and takes it off the cleaner. */
    private void freeConnection() {
        NativeCleanup.Registration registration = connRef;
        connRef = null;
        if (registration != null) {
            registration.cancel();
        }
        TlsNative.connFree(conn);
        conn = 0;
    }

    // ---- native calls ------------------------------------------------------------------------

    private long nativeHandshake(ByteBuffer src, int length) throws SSLException {
        inNativeCall = true;
        try {
            if (length == 0) {
                return TlsNative.connDoHandshake(conn, callbacks, null, null, 0, 0);
            }
            if (src.isDirect()) {
                return TlsNative.connDoHandshake(conn, callbacks, src, null, src.position(), length);
            }
            if (src.hasArray()) {
                return TlsNative.connDoHandshake(conn, callbacks, null, src.array(),
                    src.arrayOffset() + src.position(), length);
            }
            return TlsNative.connDoHandshake(conn, callbacks, null, copyOf(src, length), 0, length);
        } finally {
            inNativeCall = false;
        }
    }

    private long nativeRead(ByteBuffer src, int length, ByteBuffer dst) throws SSLException {
        ByteBuffer srcDirect = null;
        byte[] srcArray = null;
        int srcOffset = 0;
        if (length > 0) {
            if (src.isDirect()) {
                srcDirect = src;
                srcOffset = src.position();
            } else if (src.hasArray()) {
                srcArray = src.array();
                srcOffset = src.arrayOffset() + src.position();
            } else {
                srcArray = copyOf(src, length);
            }
        }
        inNativeCall = true;
        try {
            if (dst.isDirect()) {
                return TlsNative.connRead(conn, callbacks, srcDirect, srcArray, srcOffset, length,
                    dst, null, dst.position(), dst.remaining());
            }
            return TlsNative.connRead(conn, callbacks, srcDirect, srcArray, srcOffset, length,
                null, dst.array(), dst.arrayOffset() + dst.position(), dst.remaining());
        } finally {
            inNativeCall = false;
        }
    }

    private long nativeWrite(ByteBuffer src, int length) throws SSLException {
        inNativeCall = true;
        try {
            if (src.isDirect()) {
                return TlsNative.connWrite(conn, callbacks, src, null, src.position(), length);
            }
            if (src.hasArray()) {
                return TlsNative.connWrite(conn, callbacks, null, src.array(), src.arrayOffset() + src.position(),
                    length);
            }
            byte[] copy = copyOf(src, length);
            try {
                return TlsNative.connWrite(conn, callbacks, null, copy, 0, length);
            } finally {
                Arrays.fill(copy, (byte) 0);
            }
        } finally {
            inNativeCall = false;
        }
    }

    private void nativeShutdown() throws SSLException {
        inNativeCall = true;
        try {
            TlsNative.connShutdown(conn, callbacks);
        } finally {
            inNativeCall = false;
        }
    }

    private boolean nativeDtlsTimeout() throws SSLException {
        inNativeCall = true;
        try {
            return TlsNative.connDtlsHandleTimeout(conn, callbacks);
        } finally {
            inNativeCall = false;
        }
    }

    /** Copies the next bytes of a read-only heap buffer without moving its position. */
    private static byte[] copyOf(ByteBuffer src, int length) {
        byte[] copy = new byte[length];
        src.duplicate().get(copy);
        return copy;
    }

    private static int remaining(ByteBuffer[] buffers, int offset, int length) {
        long total = 0;
        for (int i = offset; i < offset + length; i++) {
            total += buffers[i].remaining();
        }
        return (int) Math.min(total, Integer.MAX_VALUE);
    }

    // ---- certificates ------------------------------------------------------------------------

    private X509Certificate[] decodeChain(byte[][] derChain) throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate[] chain = new X509Certificate[derChain.length];
        try {
            for (int i = 0; i < derChain.length; i++) {
                chain[i] = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(derChain[i]));
            }
        } catch (CertificateException e) {
            throw tlcp ? TlcpCertificates.parseFailure(e) : e;
        }
        return chain;
    }

    private void checkTrusted(X509Certificate[] chain) throws CertificateException {
        String identification = params.endpointIdentificationAlgorithm;
        checkTrusted(chain, identification);
        if (handshakeSession != null) {
            // Decides later on which connections may resume this session.
            handshakeSession.setIdentificationAlgorithm(identification);
        }
    }

    private void checkTrusted(X509Certificate[] chain, String identification) throws CertificateException {
        boolean client = params.clientMode;
        String authType;
        if (client) {
            HiTlsCipherSuite suite = HiTlsCipherSuite.forId(TlsNative.connGetCipherSuite(conn));
            authType = suite != null ? suite.authType : "UNKNOWN";
        } else {
            String algorithm = chain[0].getPublicKey().getAlgorithm();
            authType = "RSA".equals(algorithm) || "EC".equals(algorithm) || "RSASSA-PSS".equals(algorithm)
                || "ML-DSA".equals(algorithm) ? algorithm : "UNKNOWN";
        }
        X509TrustManager trustManager = context.trustManager;
        if (trustManager instanceof X509ExtendedTrustManager) {
            // The extended trust manager also does endpoint identification from the SSLParameters.
            X509ExtendedTrustManager extended = (X509ExtendedTrustManager) trustManager;
            if (socket != null) {
                if (client) {
                    extended.checkServerTrusted(chain, authType, socket);
                } else {
                    extended.checkClientTrusted(chain, authType, socket);
                }
            } else if (client) {
                extended.checkServerTrusted(chain, authType, this);
            } else {
                extended.checkClientTrusted(chain, authType, this);
            }
            if (constraints != null) {
                DisabledAlgorithms.checkConstraints(chain, trustManager.getAcceptedIssuers(), constraints);
            }
            return;
        }
        if (client) {
            trustManager.checkServerTrusted(chain, authType);
        } else {
            trustManager.checkClientTrusted(chain, authType);
        }
        // A plain trust manager only verifies the chain; SunJSSE also applies the algorithm
        // constraints here, so the disabled algorithms and the configured AlgorithmConstraints
        // still hold for a chain a plain X509TrustManager would accept.
        X509Certificate[] anchors = trustManager.getAcceptedIssuers();
        DisabledAlgorithms.checkChain(chain, anchors, constraints);
        HiTlsSession current = handshakeSession != null ? handshakeSession : session;
        if (current != null) {
            current.checkPeerSignatures(chain, anchors);
        }
        if (identification != null && !identification.isEmpty()) {
            String sniHostName = client ? hostNameOf(clientServerNames) : null;
            if (sniHostName != null) {
                try {
                    HostnameChecker.check(sniHostName, chain[0], identification);
                    return;
                } catch (CertificateException e) {
                    if (sniHostName.equalsIgnoreCase(getPeerHost())) {
                        throw e;
                    }
                    // otherwise the certificate may still match the host that was connected to
                }
            }
            HostnameChecker.check(getPeerHost(), chain[0], identification);
        }
    }

    /** Checks one of the two chains of a TLCP peer: the signing certificate comes first, in a call of its own. */
    private X509Certificate[] checkTlcpTrusted(X509Certificate[] chain) throws CertificateException {
        if (peerSigning == null) {
            checkTrusted(chain);
            peerSigning = chain;
            return chain;
        }
        checkEncryptionTrusted(chain);
        return TlcpCertificates.withEncryption(peerSigning, chain[0]);
    }

    /**
     * Checks the encryption certificate of a TLCP peer. The endpoint identification is left to the
     * signing certificate: that key proves who the peer is, and it signs the encryption certificate
     * or the handshake that carries it.
     */
    private void checkEncryptionTrusted(X509Certificate[] chain) throws CertificateException {
        X509Certificate encryption = chain[0];
        TlcpCertificates.checkEncryption(peerSigning[0], encryption);
        X509TrustManager trustManager = context.trustManager;
        X509Certificate[] anchors = trustManager.getAcceptedIssuers();
        if (params.clientMode) {
            trustManager.checkServerTrusted(chain, TlcpCertificates.encryptionAuthType(encryption));
        } else if (TlcpCertificates.sharesIssuer(peerSigning, encryption, anchors)) {
            // The JDK's trust manager turns down a client certificate that cannot sign, whoever issued
            // it. The CA is trusted already, for the signing certificate.
            encryption.checkValidity();
        } else {
            trustManager.checkClientTrusted(chain, encryption.getPublicKey().getAlgorithm());
        }
        // What an extended trust manager applies to the signing certificate through the engine or socket.
        DisabledAlgorithms.checkChain(chain, anchors, constraints);
        if (handshakeSession != null) {
            handshakeSession.checkPeerSignatures(chain, anchors);
        }
    }

    /** Maps a trust manager failure to the verdict that selects the alert. */
    private static int classify(Throwable failure) {
        for (Throwable t = failure; t != null; t = t.getCause()) {
            if (t instanceof CertificateExpiredException || t instanceof CertificateNotYetValidException) {
                return TlsNative.VERIFY_EXPIRED;
            }
            if (t instanceof CertificateRevokedException) {
                return TlsNative.VERIFY_REVOKED;
            }
            if (t instanceof CertPathBuilderException) {
                return TlsNative.VERIFY_UNKNOWN_CA;
            }
            if (t instanceof CertPathValidatorException) {
                CertPathValidatorException.Reason reason = ((CertPathValidatorException) t).getReason();
                if (reason == CertPathValidatorException.BasicReason.EXPIRED
                        || reason == CertPathValidatorException.BasicReason.NOT_YET_VALID) {
                    return TlsNative.VERIFY_EXPIRED;
                }
                if (reason == CertPathValidatorException.BasicReason.REVOKED) {
                    return TlsNative.VERIFY_REVOKED;
                }
                if (reason == PKIXReason.NO_TRUST_ANCHOR) {
                    return TlsNative.VERIFY_UNKNOWN_CA;
                }
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return TlsNative.VERIFY_FAILED;
    }

    private String chooseServerAlias(X509KeyManager keyManager, String keyType) {
        if (keyManager instanceof X509ExtendedKeyManager && socket == null) {
            return ((X509ExtendedKeyManager) keyManager).chooseEngineServerAlias(keyType, null, this);
        }
        return keyManager.chooseServerAlias(keyType, null, socket);
    }

    private String chooseClientAlias(X509KeyManager keyManager, String[] types, Principal[] issuers) {
        if (keyManager instanceof X509ExtendedKeyManager && socket == null) {
            return ((X509ExtendedKeyManager) keyManager).chooseEngineClientAlias(types, issuers, this);
        }
        return keyManager.chooseClientAlias(types, issuers, socket);
    }

    private void installClientIdentity(X509KeyManager keyManager, int[] schemes, Principal[] issuers)
            throws SSLException {
        Set<String> types = HiTlsSignatureScheme.clientKeyTypes(schemes);
        while (!types.isEmpty()) {
            String alias = chooseClientAlias(keyManager, types.toArray(new String[0]),
                issuers == null ? null : issuers.clone());
            if (alias == null) {
                return;
            }
            X509Certificate[] chain = keyManager.getCertificateChain(alias);
            if (chain == null || chain.length == 0) {
                return;
            }
            // Only (D)TLS 1.3 binds an ECDSA signature scheme to a particular curve.
            PublicKey key = chain[0].getPublicKey();
            boolean wrongCurve = HiTlsProtocol.is13(handshakeSession.getProtocol()) && key instanceof ECPublicKey
                && !HiTlsSignatureScheme.supportsClientCurve(schemes, (ECPublicKey) key);
            if (!wrongCurve && installIdentity(keyManager, alias, chain) != IdentityStatus.RESTRICTED) {
                return;
            }
            // Retry only while the key manager honors the remaining types.
            String type = key instanceof ECPublicKey ? "EC" : key.getAlgorithm();
            if (!types.remove(type)) {
                return;
            }
            if ("EdDSA".equals(type) || "Ed25519".equals(type)) {
                types.remove("EdDSA");
                types.remove("Ed25519");
            }
        }
    }

    /**
     * Installs the certificates of a TLCP connection. A server needs both of them. So does a client
     * if the cipher suite uses its encryption certificate; otherwise it may have the signing
     * certificate only, or none. As in TLS, a key manager that chooses no alias has declined.
     */
    private void installTlcpIdentity(X509KeyManager keyManager, Principal[] issuers) throws SSLException {
        boolean client = params.clientMode;
        HiTlsCipherSuite suite = client ? HiTlsCipherSuite.forId(TlsNative.connGetCipherSuite(conn)) : null;
        boolean optional = client && (suite == null || !suite.clientPair);
        String chosen;
        String[] aliases;
        if (client) {
            chosen = chooseClientAlias(keyManager, new String[] {TLCP_KEY_TYPE},
                issuers == null ? null : issuers.clone());
            aliases = keyManager.getClientAliases(TLCP_KEY_TYPE, issuers);
        } else {
            chosen = chooseServerAlias(keyManager, TLCP_KEY_TYPE);
            aliases = keyManager.getServerAliases(TLCP_KEY_TYPE, null);
        }
        TlcpCertificates.Pair pair = chosen == null ? null
            : TlcpCertificates.select(keyManager, chosen, aliases, optional);
        if (pair == null) {
            if (optional) {
                return;
            }
            throw new SSLHandshakeException((client ? "The server chose " + suite + ", but the key manager"
                : "The key manager") + " provides no pair of SM2 certificates with different keys, one to sign"
                + " (key usage digitalSignature or nonRepudiation) and one to encrypt (keyEncipherment,"
                + " dataEncipherment or keyAgreement)");
        }
        try {
            DisabledAlgorithms.checkConstraints(pair.signing, null, constraints);
            DisabledAlgorithms.checkConstraints(pair.encryption, null, constraints);
        } catch (CertificateException e) {
            if (optional && e instanceof DisabledAlgorithms.ConstraintViolation) {
                return;
            }
            throw new SSLException("The certificates of alias '" + pair.signingAlias + "' and '"
                + pair.encryptionAlias + "' are restricted", e);
        }
        byte[] signingKey = null;
        byte[] encryptionKey = null;
        try {
            signingKey = encodedKey(keyManager, pair.signingAlias);
            encryptionKey = pair.encryption == null ? null : encodedKey(keyManager, pair.encryptionAlias);
            if (signingKey == null || (pair.encryption != null && encryptionKey == null)) {
                throw new SSLException("The key manager has no private key for alias '"
                    + (signingKey == null ? pair.signingAlias : pair.encryptionAlias) + "'");
            }
            byte[] signing = pair.signing[0].getEncoded();
            List<X509Certificate> authorities = pair.issuers();
            byte[][] encodedAuthorities = new byte[authorities.size()][];
            for (int i = 0; i < encodedAuthorities.length; i++) {
                encodedAuthorities[i] = authorities.get(i).getEncoded();
            }
            TlsNative.connSetTlcpCertificates(conn, signing, signingKey,
                pair.encryption == null ? null : pair.encryption[0].getEncoded(), encryptionKey, encodedAuthorities);
            identities.add(new Identity(pair.certificates(), signing));
            if (!client) {
                serverAliases = new LinkedHashSet<>(Arrays.asList(pair.signingAlias, pair.encryptionAlias));
            }
        } catch (CertificateException e) {
            throw new SSLException("Cannot encode the certificates of alias '" + pair.signingAlias + "'", e);
        } finally {
            wipe(signingKey);
            wipe(encryptionKey);
        }
    }

    private static void wipe(byte[] key) {
        if (key != null) {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** Returns the PKCS#8 encoding of a private key, or null if the key manager does not have the key. */
    private static byte[] encodedKey(X509KeyManager keyManager, String alias) throws SSLException {
        PrivateKey key = keyManager.getPrivateKey(alias);
        if (key == null) {
            return null;
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null || !"PKCS#8".equalsIgnoreCase(key.getFormat())) {
            throw new SSLException("The private key of alias '" + alias
                + "' has no PKCS#8 encoding; keys that cannot be exported are not supported");
        }
        return encoded;
    }

    private enum IdentityStatus { INSTALLED, RESTRICTED, UNAVAILABLE }

    private IdentityStatus installIdentity(X509KeyManager keyManager, String alias, X509Certificate[] chain)
            throws SSLException {
        try {
            DisabledAlgorithms.checkConstraints(chain, null, constraints);
        } catch (CertificateException e) {
            if (params.clientMode && e instanceof DisabledAlgorithms.ConstraintViolation) {
                return IdentityStatus.RESTRICTED;
            }
            throw new SSLException("Certificate chain of alias '" + alias + "' is restricted", e);
        }
        byte[] encodedKey = chain == null || chain.length == 0 ? null : encodedKey(keyManager, alias);
        if (encodedKey == null) {
            return IdentityStatus.UNAVAILABLE;
        }
        try {
            byte[][] encodedChain = new byte[chain.length][];
            for (int i = 0; i < chain.length; i++) {
                encodedChain[i] = chain[i].getEncoded();
            }
            TlsNative.connSetCertificate(conn, encodedChain, encodedKey);
            identities.add(new Identity(chain.clone(), encodedChain[0]));
            return IdentityStatus.INSTALLED;
        } catch (CertificateException e) {
            throw new SSLException("Cannot encode the certificate chain of alias '" + alias + "'", e);
        } finally {
            Arrays.fill(encodedKey, (byte) 0);
        }
    }

    private void refreshHandshakeSession() {
        HiTlsSession current = handshakeSession;
        if (current == null || conn == 0) {
            return;
        }
        HiTlsCipherSuite suite = HiTlsCipherSuite.forId(TlsNative.connGetCipherSuite(conn));
        current.setNegotiated(HiTlsProtocol.name(TlsNative.connGetVersion(conn), family),
            suite != null ? suite.name : HiTlsCipherSuite.NULL_SUITE);
    }

    /** Upcalls from the stack. They run on the thread that is inside wrap or unwrap. */
    private final class NativeCallbacks implements TlsNative.Callbacks {
        private int[] activeSuites;

        @Override
        public int verifyCertificateChain(byte[][] derChain) {
            try {
                X509Certificate[] chain = decodeChain(derChain);
                refreshHandshakeSession();
                if (tlcp) {
                    chain = checkTlcpTrusted(chain);
                } else {
                    checkTrusted(chain);
                }
                if (handshakeSession != null) {
                    handshakeSession.setPeerCertificates(chain);
                }
                return TlsNative.VERIFY_OK;
            } catch (CertificateException | RuntimeException e) {
                callbackFailure = e;
                return classify(e);
            }
        }

        /**
         * A client is asked when the server requests a certificate. A server is asked for every
         * ClientHello, before anything has been negotiated: the stack only considers TLS 1.3
         * once it holds a certificate.
         */
        @Override
        public boolean selectCertificate(int[] clientSchemes) {
            try {
                refreshHandshakeSession();
                X509KeyManager keyManager = context.keyManager;
                if (!params.clientMode && serverAliases != null) {
                    // Second ClientHello of this handshake (cookie exchange or HelloRetryRequest).
                    return true;
                }
                TlsNative.connClearCertificates(conn);
                identities.clear();
                if (tlcp) {
                    installTlcpIdentity(keyManager, params.clientMode ? peerCertificateAuthorities() : null);
                    return true;
                }
                if (params.clientMode) {
                    installClientIdentity(keyManager, clientSchemes, peerCertificateAuthorities());
                    return true;
                }
                Set<String> aliases = new LinkedHashSet<>();
                for (String keyType : SERVER_KEY_TYPES) {
                    String alias = chooseServerAlias(keyManager, keyType);
                    if (alias != null) {
                        aliases.add(alias);
                    }
                }
                SSLException unusable = null;
                for (String alias : aliases) {
                    try {
                        installIdentity(keyManager, alias, keyManager.getCertificateChain(alias));
                    } catch (SSLException e) {
                        // Another alias may still do; remember why this one was skipped.
                        unusable = e;
                    }
                }
                if (identities.isEmpty()) {
                    callbackFailure = unusable != null ? unusable
                        : new SSLHandshakeException("The key manager has no certificate for this server");
                    return false;
                }
                serverAliases = aliases;
                return true;
            } catch (SSLException | RuntimeException e) {
                callbackFailure = e;
                return false;
            }
        }

        private Principal[] peerCertificateAuthorities() {
            byte[][] names = TlsNative.connGetPeerCAList(conn);
            if (names == null) {
                return null;
            }
            List<Principal> issuers = new ArrayList<>(names.length);
            for (byte[] name : names) {
                try {
                    issuers.add(new X500Principal(name));
                } catch (IllegalArgumentException e) {
                    // skip a name that does not parse
                }
            }
            return issuers.isEmpty() ? null : issuers.toArray(new Principal[0]);
        }

        @Override
        public int selectApplicationProtocol(byte[] clientProtocols) {
            try {
                List<String> offered = new ArrayList<>();
                List<Integer> offsets = new ArrayList<>();
                for (int i = 0; i < clientProtocols.length;) {
                    int length = clientProtocols[i] & 0xff;
                    if (length == 0 || i + 1 + length > clientProtocols.length) {
                        return TlsNative.ALPN_FATAL;
                    }
                    offered.add(new String(clientProtocols, i + 1, length, StandardCharsets.ISO_8859_1));
                    offsets.add(i);
                    i += 1 + length;
                }
                String selected = null;
                if (socketAlpnSelector != null || engineAlpnSelector != null) {
                    List<String> view = Collections.unmodifiableList(offered);
                    selected = socketAlpnSelector != null ? socketAlpnSelector.apply(view)
                        : engineAlpnSelector.apply(HiTlsEngine.this, view);
                    if (selected == null) {
                        return TlsNative.ALPN_FATAL;
                    }
                    if (selected.isEmpty()) {
                        applicationProtocol = "";
                        return TlsNative.ALPN_NO_ACK;
                    }
                } else {
                    if (params.applicationProtocols.length == 0) {
                        applicationProtocol = "";
                        return TlsNative.ALPN_NO_ACK;
                    }
                    for (String candidate : params.applicationProtocols) {
                        if (offered.contains(candidate)) {
                            selected = candidate;
                            break;
                        }
                    }
                }
                int index = selected == null ? -1 : offered.indexOf(selected);
                if (index < 0) {
                    return TlsNative.ALPN_FATAL;
                }
                applicationProtocol = selected;
                return offsets.get(index);
            } catch (RuntimeException e) {
                callbackFailure = e;
                return TlsNative.ALPN_FATAL;
            }
        }

        @Override
        public int serverNameRequested(byte[] hostName) {
            try {
                SNIHostName name = null;
                try {
                    // From the wire bytes, not from a decoded string: the raw form carries no
                    // replacement characters, and an illegal name is rejected just the same.
                    name = new SNIHostName(hostName.clone());
                } catch (IllegalArgumentException e) {
                    // not a legal host name
                }
                if (name != null && handshakeSession != null) {
                    handshakeSession.setRequestedServerNames(Collections.<SNIServerName>singletonList(name));
                }
                Collection<SNIMatcher> matchers = params.sniMatchers;
                if (matchers == null || matchers.isEmpty()) {
                    // Without matchers every name is fine. It is acknowledged so that the stack keeps
                    // it with the session, which it requires to resume a TLS 1.2 session later on.
                    return name != null ? TlsNative.SNI_ACCEPT : TlsNative.SNI_NO_ACK;
                }
                if (name != null) {
                    for (SNIMatcher matcher : matchers) {
                        if (matcher.getType() == name.getType() && matcher.matches(name)) {
                            return TlsNative.SNI_ACCEPT;
                        }
                    }
                }
                return TlsNative.SNI_REJECT;
            } catch (RuntimeException e) {
                callbackFailure = e;
                return TlsNative.SNI_REJECT;
            }
        }

        @Override
        public void peerSignatureSchemes(byte[] schemes) {
            if (handshakeSession != null) {
                handshakeSession.setPeerSignatureAlgorithms(schemes);
            }
        }

        @Override
        public boolean sessionTicket(byte[] ticket, int lifetime) {
            if (handshakeSession == null) {
                return false;
            }
            try {
                ByteBuffer id = ByteBuffer.wrap(MessageDigest.getInstance("SHA-256").digest(ticket));
                if (lifetime >= 0) {
                    handshakeSession.addTicket(id, lifetime);
                    return true;
                }
                X509Certificate[] chain = context.serverSessionContext.ticketIdentity(id);
                handshakeSession.setLocalCertificates(chain);
                return chain != null;
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public long findSession(byte[] id) {
            return context.serverSessionContext.findSession(id, activeSuites, handshakeSession);
        }

        @Override
        public boolean newSession(long nativeSession) {
            try {
                HiTlsSession owner = session != null ? session : handshakeSession;
                if (owner == null) {
                    return false;
                }
                if (session == null) {
                    // TLS 1.2 hands the session out before the handshake has been wrapped up.
                    refreshHandshakeSession();
                }
                HiTlsSessionContext sessions = params.clientMode
                    ? context.clientSessionContext : context.serverSessionContext;
                return sessions.putResumable(peerKey, nativeSession, owner);
            } catch (RuntimeException e) {
                return false;
            }
        }
    }
}
