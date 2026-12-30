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
import java.security.AlgorithmConstraints;
import java.security.Principal;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSessionBindingEvent;
import javax.net.ssl.SSLSessionBindingListener;
import javax.net.ssl.SSLSessionContext;

/**
 * Session of one connection. The same object serves as the handshake session while the
 * handshake is running and is filled in as the negotiation proceeds.
 */
final class HiTlsSession extends ExtendedSSLSession {
    /** Record payload limit of TLS and DTLS. */
    static final int APPLICATION_BUFFER_SIZE = 16384;
    /** Largest TLS record the engine accepts: header plus the maximum encrypted body (2^14 + 2048). */
    static final int TLS_PACKET_BUFFER_SIZE = 5 + 16384 + 2048;
    /** Largest DTLS record: header and worst case expansion of a full fragment. */
    static final int DTLS_PACKET_BUFFER_SIZE = 16717;

    /** Local fallback before handshake. */
    private static final String[] SIGNATURE_ALGORITHMS = {
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA",
        "Ed25519", "EdDSA",
        "RSASSA-PSS",
        "SHA256withRSA", "SHA384withRSA", "SHA512withRSA",
        "SHA224withECDSA", "SHA224withRSA",
        "SHA1withECDSA", "SHA1withRSA",
    };

    private static final byte[] NO_ID = new byte[0];

    private final HiTlsSessionContext context;
    private final String peerHost;
    private final int peerPort;
    private final boolean dtls;
    private final Map<String, Object> values = new HashMap<>();

    private volatile long creationTime = System.currentTimeMillis();
    private volatile long lastAccessedTime = creationTime;
    private volatile byte[] id = NO_ID;
    private volatile String protocol = HiTlsProtocol.NONE;
    private volatile String cipherSuite = HiTlsCipherSuite.NULL_SUITE;
    private volatile X509Certificate[] peerCertificates;
    private volatile X509Certificate[] localCertificates;
    private List<ByteBuffer> tickets;
    private long ticketExpiry = Long.MAX_VALUE;
    private volatile List<SNIServerName> requestedServerNames = Collections.emptyList();
    private volatile String identificationAlgorithm;
    private volatile AtomicBoolean validity;
    /** Owned by the session context and accessed under its lock. */
    HiTlsSessionContext.Resumable resumable;
    HiTlsSessionContext.Resumable offered;
    private volatile HiTlsSignatureScheme.Selection signatureSchemes;
    private volatile String[] peerSignatureAlgorithms = new String[0];

    HiTlsSession(HiTlsSessionContext context, String peerHost, int peerPort, boolean dtls) {
        this.context = context;
        this.peerHost = peerHost;
        this.peerPort = peerPort;
        this.dtls = dtls;
    }

    // ---- state set by the engine -------------------------------------------------------------

    void setNegotiated(String protocol, String cipherSuite) {
        this.protocol = protocol;
        this.cipherSuite = cipherSuite;
    }

    void setId(byte[] id) {
        this.id = id == null ? NO_ID : id;
    }

    void setPeerCertificates(X509Certificate[] chain) {
        this.peerCertificates = chain;
    }

    boolean hasPeerCertificates() {
        return peerCertificates != null;
    }

    void setSignatureSchemes(HiTlsSignatureScheme.Selection schemes) {
        signatureSchemes = schemes;
    }

    void checkPeerSignatures(X509Certificate[] chain, X509Certificate[] anchors) throws CertificateException {
        if (signatureSchemes != null && chain != null) {
            signatureSchemes.checkChain(chain, anchors);
        }
    }

    void checkConstraints(AlgorithmConstraints constraints, X509Certificate[] anchors) throws CertificateException {
        for (X509Certificate[] chain : chains(peerCertificates)) {
            checkPeerSignatures(chain, anchors);
            DisabledAlgorithms.checkConstraints(chain, anchors, constraints);
        }
        for (X509Certificate[] chain : chains(localCertificates)) {
            DisabledAlgorithms.checkConstraints(chain, null, constraints);
        }
    }

    /** TLCP reports two chains as one array. */
    private X509Certificate[][] chains(X509Certificate[] certificates) {
        return HiTlsProtocol.TLCP11.equals(protocol) || HiTlsProtocol.DTLCP11.equals(protocol)
            ? TlcpCertificates.chains(certificates) : new X509Certificate[][] {certificates};
    }

    void addTicket(ByteBuffer id, int lifetime) {
        if (tickets == null) {
            tickets = new ArrayList<>(2);
        }
        tickets.add(id);
        ticketExpiry = Math.min(ticketExpiry, creationTime + lifetime * 1000L);
    }

    long ticketExpiry() {
        return ticketExpiry;
    }

    List<ByteBuffer> tickets() {
        return tickets == null ? Collections.emptyList() : tickets;
    }

    X509Certificate[] localChain() {
        return localCertificates;
    }

    void setLocalCertificates(X509Certificate[] chain) {
        this.localCertificates = chain;
    }

    void setRequestedServerNames(List<SNIServerName> names) {
        this.requestedServerNames = names == null ? Collections.<SNIServerName>emptyList() : names;
    }

    /** Records the endpoint identification algorithm the peer certificate was checked with. */
    void setIdentificationAlgorithm(String algorithm) {
        this.identificationAlgorithm = algorithm == null || algorithm.isEmpty() ? null : algorithm;
    }

    /** Returns the endpoint identification algorithm the peer certificate passed, or null. */
    String getIdentificationAlgorithm() {
        return identificationAlgorithm;
    }

    /** A server revokes every view of a resumed session by its shared ID. */
    void establish(HiTlsSession previous) {
        lastAccessedTime = System.currentTimeMillis();
        if (previous != null) {
            creationTime = previous.creationTime;
            validity = previous.validity;
        } else {
            validity = new AtomicBoolean(true);
        }
    }

    boolean isEstablished() {
        return validity != null;
    }

    void markInvalid() {
        if (validity != null) {
            validity.set(false);
        }
    }

    boolean expireIfCreatedBy(long cutoff) {
        if (creationTime > cutoff && (tickets == null || System.currentTimeMillis() < ticketExpiry)) {
            return false;
        }
        markInvalid();
        return true;
    }

    /** Takes over what a resumed handshake does not exchange again. */
    void inheritFrom(HiTlsSession original) {
        this.creationTime = original.creationTime;
        if (this.localCertificates == null) {
            this.localCertificates = original.localCertificates;
        }
        if (this.peerCertificates == null) {
            this.peerCertificates = original.peerCertificates;
        }
        if (this.identificationAlgorithm == null) {
            this.identificationAlgorithm = original.identificationAlgorithm;
        }
    }

    // ---- SSLSession --------------------------------------------------------------------------

    @Override
    public byte[] getId() {
        return id.clone();
    }

    @Override
    public SSLSessionContext getSessionContext() {
        return context;
    }

    @Override
    public long getCreationTime() {
        return creationTime;
    }

    @Override
    public long getLastAccessedTime() {
        return lastAccessedTime;
    }

    @Override
    public void invalidate() {
        markInvalid();
        if (context != null) {
            context.remove(this);
        }
    }

    @Override
    public boolean isValid() {
        AtomicBoolean state = validity;
        if (state == null || !state.get()) {
            return false;
        }
        if (context != null) {
            context.expireIfNeeded(this);
        }
        return state.get();
    }

    @Override
    public void putValue(String name, Object value) {
        if (name == null || value == null) {
            throw new IllegalArgumentException("name and value must not be null");
        }
        Object old;
        synchronized (values) {
            old = values.put(name, value);
        }
        if (value instanceof SSLSessionBindingListener) {
            ((SSLSessionBindingListener) value).valueBound(new SSLSessionBindingEvent(this, name));
        }
        if (old instanceof SSLSessionBindingListener) {
            ((SSLSessionBindingListener) old).valueUnbound(new SSLSessionBindingEvent(this, name));
        }
    }

    @Override
    public Object getValue(String name) {
        if (name == null) {
            throw new IllegalArgumentException("name must not be null");
        }
        synchronized (values) {
            return values.get(name);
        }
    }

    @Override
    public void removeValue(String name) {
        if (name == null) {
            throw new IllegalArgumentException("name must not be null");
        }
        Object old;
        synchronized (values) {
            old = values.remove(name);
        }
        if (old instanceof SSLSessionBindingListener) {
            ((SSLSessionBindingListener) old).valueUnbound(new SSLSessionBindingEvent(this, name));
        }
    }

    @Override
    public String[] getValueNames() {
        synchronized (values) {
            return values.keySet().toArray(new String[0]);
        }
    }

    @Override
    public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
        X509Certificate[] chain = peerCertificates;
        if (chain == null || chain.length == 0) {
            throw new SSLPeerUnverifiedException("peer not authenticated");
        }
        return chain.clone();
    }

    @Override
    public Certificate[] getLocalCertificates() {
        X509Certificate[] chain = localCertificates;
        return chain == null ? null : chain.clone();
    }

    @Override
    @SuppressWarnings({"deprecation", "removal"})
    public javax.security.cert.X509Certificate[] getPeerCertificateChain() throws SSLPeerUnverifiedException {
        throw new UnsupportedOperationException(
            "getPeerCertificateChain is deprecated, use getPeerCertificates instead");
    }

    @Override
    public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
        X509Certificate[] chain = peerCertificates;
        if (chain == null || chain.length == 0) {
            throw new SSLPeerUnverifiedException("peer not authenticated");
        }
        return chain[0].getSubjectX500Principal();
    }

    @Override
    public Principal getLocalPrincipal() {
        X509Certificate[] chain = localCertificates;
        return chain == null || chain.length == 0 ? null : chain[0].getSubjectX500Principal();
    }

    @Override
    public String getCipherSuite() {
        return cipherSuite;
    }

    @Override
    public String getProtocol() {
        return protocol;
    }

    @Override
    public String getPeerHost() {
        return peerHost;
    }

    @Override
    public int getPeerPort() {
        return peerPort;
    }

    @Override
    public int getPacketBufferSize() {
        return dtls ? DTLS_PACKET_BUFFER_SIZE : TLS_PACKET_BUFFER_SIZE;
    }

    @Override
    public int getApplicationBufferSize() {
        return APPLICATION_BUFFER_SIZE;
    }

    // ---- ExtendedSSLSession ------------------------------------------------------------------

    @Override
    public String[] getLocalSupportedSignatureAlgorithms() {
        return signatureSchemes == null ? SIGNATURE_ALGORITHMS.clone() : signatureSchemes.certificateAlgorithms();
    }

    void setPeerSignatureAlgorithms(byte[] schemes) {
        peerSignatureAlgorithms = HiTlsSignatureScheme.peerAlgorithms(schemes);
    }

    @Override
    public String[] getPeerSupportedSignatureAlgorithms() {
        return peerSignatureAlgorithms.clone();
    }

    @Override
    public List<SNIServerName> getRequestedServerNames() {
        return requestedServerNames;
    }

    /**
     * Stapled OCSP responses (Java 9 API, declared without {@code @Override} to keep Java 8
     * source compatibility). Stapling is not used, so there are none; the JDK trust manager
     * calls this for every server chain it checks.
     */
    public List<byte[]> getStatusResponses() {
        return Collections.emptyList();
    }

    @Override
    public String toString() {
        return "HiTlsSession[" + protocol + ", " + cipherSuite + "]";
    }
}
