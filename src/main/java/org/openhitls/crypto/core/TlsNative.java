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

package org.openhitls.crypto.core;

import java.nio.ByteBuffer;

import javax.net.ssl.SSLException;

import org.openhitls.crypto.jce.provider.NativeLoader;

/**
 * JNI bindings for the openHiTLS protocol stack: TLS, DTLS, TLCP and DTLCP.
 *
 * <p>Not part of the public API, although the class and its methods must be visible to the
 * JSSE and JCE code of this provider, which lives in other packages. The signatures, the
 * handles and the semantics of every method are free to change with this provider; nothing
 * outside it should call them.</p>
 *
 * <p>A "config" handle wraps the {@code HITLS_Config} for one side of an SSLContext.
 * A "conn" handle wraps one {@code HITLS_Ctx} and its in-memory transport. Inbound records are handed to
 * the native side for the duration of a call and outbound records are queued natively until
 * they are drained with {@link #connDrainOutbound}.</p>
 *
 * <p>A conn handle is not thread safe. Callers must serialize every call on the same handle
 * and must not use it after {@link #connFree}.</p>
 */
public final class TlsNative {
    /** TLS 1.2 protocol version on the wire. */
    public static final int VERSION_TLS12 = 0x0303;
    /** TLS 1.3 protocol version on the wire. */
    public static final int VERSION_TLS13 = 0x0304;
    /** DTLS 1.2 protocol version on the wire. */
    public static final int VERSION_DTLS12 = 0xfefd;
    /** DTLS 1.3 protocol version on the wire. */
    public static final int VERSION_DTLS13 = 0xfefc;
    /** Protocol version on the wire of both TLCP 1.1 and DTLCP 1.1. */
    public static final int VERSION_TLCP11 = 0x0101;

    /** The operation completed. */
    public static final int STATUS_OK = 0;
    /** More inbound network data is needed. */
    public static final int STATUS_WANT_READ = 1;
    /** Outbound network data could not be queued. */
    public static final int STATUS_WANT_WRITE = 2;
    /** The peer closed its side of the connection with close_notify. */
    public static final int STATUS_CLOSED = 3;

    /** Client authentication is not requested. */
    public static final int CLIENT_AUTH_NONE = 0;
    /** Client authentication is requested but optional. */
    public static final int CLIENT_AUTH_OPTIONAL = 1;
    /** Client authentication is required. */
    public static final int CLIENT_AUTH_REQUIRED = 2;

    /** {@link Callbacks#verifyCertificateChain} result: the chain is trusted. */
    public static final int VERIFY_OK = 0;
    /** {@link Callbacks#verifyCertificateChain} result: generic failure (bad_certificate). */
    public static final int VERIFY_FAILED = 1;
    /** {@link Callbacks#verifyCertificateChain} result: a certificate has expired. */
    public static final int VERIFY_EXPIRED = 2;
    /** {@link Callbacks#verifyCertificateChain} result: a certificate was revoked. */
    public static final int VERIFY_REVOKED = 3;
    /** {@link Callbacks#verifyCertificateChain} result: no trust anchor was found. */
    public static final int VERIFY_UNKNOWN_CA = 4;

    /** {@link Callbacks#selectApplicationProtocol} result: do not negotiate ALPN. */
    public static final int ALPN_NO_ACK = -1;
    /** {@link Callbacks#selectApplicationProtocol} result: abort with no_application_protocol. */
    public static final int ALPN_FATAL = -2;

    /** {@link Callbacks#serverNameRequested} result: accept and acknowledge the name. */
    public static final int SNI_ACCEPT = 0;
    /** {@link Callbacks#serverNameRequested} result: continue without acknowledging. */
    public static final int SNI_NO_ACK = 1;
    /** {@link Callbacks#serverNameRequested} result: abort with unrecognized_name. */
    public static final int SNI_REJECT = 2;

    static {
        NativeLoader.load();
        initIDs();
    }

    private TlsNative() {
    }

    /**
     * Upcalls made by the native code while {@link #connDoHandshake}, {@link #connRead},
     * {@link #connWrite}, {@link #connShutdown} or {@link #connDtlsHandleTimeout} is running.
     * They are invoked on the calling thread. Implementations should not throw: a failure is
     * reported through the return value, and anything thrown anyway aborts the operation and
     * is rethrown by the native method that was running.
     */
    public interface Callbacks {
        /**
         * Validates the certificate chain presented by the peer.
         *
         * <p>A TLCP or DTLCP peer has two leaves that share their issuers. The signing certificate
         * comes first, in a call of its own. A second call presents the encryption certificate if
         * the connection uses it: always on a client, with an ECDHE cipher suite on a server.</p>
         *
         * @param derChain the peer chain, leaf first, each certificate DER encoded
         * @return one of the {@code VERIFY_*} constants
         */
        int verifyCertificateChain(byte[][] derChain);

        /**
         * Asks for the local certificate. The implementation installs it with
         * {@link #connSetCertificate} or {@link #connSetTlcpCertificates}; leaving the connection
         * without a certificate is valid for a client that has none to offer.
         *
         * <p>A client is asked when the server requests a certificate. A server is asked for
         * every ClientHello, right after {@link #serverNameRequested} and before the protocol
         * version and the cipher suite have been negotiated.</p>
         *
         * @param clientSchemes shared CertificateVerify scheme IDs in preference order, null on servers.
         *                      TLCP and DTLCP do not negotiate schemes, the array is empty then.
         * @return {@code true} to continue the handshake, {@code false} to abort it
         */
        boolean selectCertificate(int[] clientSchemes);

        /**
         * Server side ALPN selection.
         *
         * @param clientProtocols the protocol list offered by the client in wire format
         *                        (each entry is a length byte followed by the name)
         * @return the offset of the chosen entry within {@code clientProtocols},
         *         {@link #ALPN_NO_ACK} or {@link #ALPN_FATAL}
         */
        int selectApplicationProtocol(byte[] clientProtocols);

        /**
         * Server side notification of the host name carried in the server_name extension.
         * Called for every ClientHello that has one, before anything else is decided.
         *
         * @return one of the {@code SNI_*} constants
         */
        int serverNameRequested(byte[] hostName);

        /** Peer's certificate signature schemes, falling back to its handshake schemes (RFC 8446, 4.2.3). */
        void peerSignatureSchemes(byte[] schemes);

        /** Records an issued ticket or checks an offer (lifetime -1) against the server cache. */
        boolean sessionTicket(byte[] ticket, int lifetime);

        /** Transfers one server session reference to the stack, or returns zero. */
        long findSession(byte[] id);

        /**
         * A resumable session became available.
         *
         * @param session a session handle carrying one reference
         * @return {@code true} if the callee took ownership of the reference and will release
         *         it with {@link #sessionFree}
         */
        boolean newSession(long session);
    }

    /** Extracts the status code from a packed result. */
    public static int status(long result) {
        return (int) (result & 0xff);
    }

    /** Extracts the number of consumed input bytes from a packed result. */
    public static int consumed(long result) {
        return (int) ((result >>> 8) & 0xffffffffL);
    }

    /** Extracts the number of produced output bytes from a packed result. */
    public static int produced(long result) {
        return (int) (result >>> 40);
    }

    private static native void initIDs();

    /**
     * Returns the IANA name of a cipher suite, or {@code null} if the loaded openHiTLS build
     * does not provide it.
     */
    public static native String cipherSuiteName(int cipherSuite);

    /**
     * Returns whether the loaded openHiTLS build knows a key exchange group under {@code name},
     * the ASCII name used in its group lists.
     */
    public static native boolean namedGroupAvailable(byte[] name);

    // ---- config ----------------------------------------------------------------------------

    /**
     * Creates a config for one protocol family.
     *
     * @param dtls whether records travel in datagrams (DTLS, DTLCP) or in a stream (TLS, TLCP)
     * @param tlcp whether the protocol is TLCP or DTLCP
     */
    public static native long configNew(boolean dtls, boolean tlcp, boolean server) throws SSLException;

    public static native void configFree(long config);

    public static native void configSetSessionTimeout(long config, long seconds) throws SSLException;

    // ---- connection setup ------------------------------------------------------------------

    /**
     * Creates a connection from a config. {@code dtls} and {@code tlcp} must match the protocol
     * family the config was created for. A server that enables 1.3 needs its own ticket callback
     * state. TLCP and DTLCP have a single version, so {@code enable13} does not apply to them.
     */
    public static native long connNew(long config, boolean client, boolean dtls, boolean tlcp, boolean enable13)
        throws SSLException;

    public static native void connFree(long conn);

    /** Sets the version range of a TLS or DTLS connection; the version of TLCP and DTLCP is fixed. */
    public static native void connSetVersions(long conn, int minVersion, int maxVersion) throws SSLException;

    /**
     * Sets the enabled cipher suites.
     *
     * @param clearTls13 drop the TLS 1.3 defaults because {@code cipherSuites} holds none
     */
    public static native void connSetCipherSuites(long conn, int[] cipherSuites, boolean clearTls13)
        throws SSLException;

    /**
     * Sets the key exchange groups.
     *
     * @param groupList the list in the notation of {@code HITLS_SetGroupList}, in ASCII
     */
    public static native void connSetNamedGroups(long conn, byte[] groupList) throws SSLException;

    public static native void connSetSignatureSchemes(long conn, String[] schemes) throws SSLException;

    public static native void connSetClientAuth(long conn, int mode) throws SSLException;

    /** Makes a server pick the cipher suite by its own preference order instead of the client's. */
    public static native void connSetCipherServerPreference(long conn, boolean enabled) throws SSLException;

    public static native void connSetServerName(long conn, byte[] hostName) throws SSLException;

    /** Sets the ALPN list offered by a client, in wire format. */
    public static native void connSetAlpnProtocols(long conn, byte[] protocols) throws SSLException;

    /**
     * Offers {@code session} for resumption, or withdraws the offer if {@code session} is 0. The
     * handle stays owned by the caller.
     */
    public static native void connSetSession(long conn, long session) throws SSLException;

    /**
     * Returns the host name the stack associates with the connection, or {@code null}. For a
     * client that has not started its handshake and has no server name set yet, this is the name
     * kept in the session it offers, provided its highest version is below (D)TLS 1.3. In that
     * case this name, and not the one set with {@link #connSetServerName}, goes into the
     * ClientHello.
     */
    public static native byte[] connGetServerName(long conn);

    public static native void connSetMaxSendFragment(long conn, int length) throws SSLException;

    /** Sets the largest datagram a DTLS connection may produce. */
    public static native void connSetMtu(long conn, int mtu) throws SSLException;

    /** Disables DTLS handshake retransmissions before the first flight. */
    public static native void connDisableRetransmissions(long conn) throws SSLException;

    /** Bytes identifying the peer; a DTLS server binds its HelloVerifyRequest cookie to them. */
    public static native void connSetPeerAddress(long conn, byte[] address);

    /**
     * Installs a certificate chain and its private key.
     *
     * @param derChain  the chain, leaf first, each certificate DER encoded
     * @param pkcs8Key  the unencrypted PKCS#8 encoding of the private key of the leaf
     */
    public static native void connSetCertificate(long conn, byte[][] derChain, byte[] pkcs8Key) throws SSLException;

    /**
     * Installs the certificates of a TLCP or DTLCP connection. If that fails, the connection is
     * left without certificates.
     *
     * @param signCertificate the DER encoded signing certificate
     * @param signKey the unencrypted PKCS#8 encoding of its private key
     * @param encCertificate the DER encoded encryption certificate; null on a client without one
     * @param encKey the unencrypted PKCS#8 encoding of its private key; null without a certificate
     * @param issuers the DER encoded CA certificates to send along, may be null
     */
    public static native void connSetTlcpCertificates(long conn, byte[] signCertificate, byte[] signKey,
            byte[] encCertificate, byte[] encKey, byte[][] issuers) throws SSLException;

    public static native void connClearCertificates(long conn);

    // ---- handshake and record I/O ----------------------------------------------------------

    /**
     * Advances the handshake. Network input is passed either as a direct buffer or as an
     * array; {@code srcLen} may be 0. Returns a packed result, see {@link #status} and
     * {@link #consumed}.
     */
    public static native long connDoHandshake(long conn, Callbacks callbacks,
            ByteBuffer srcDirect, byte[] srcArray, int srcOff, int srcLen) throws SSLException;

    /**
     * Decrypts application data. Returns a packed result, see {@link #status},
     * {@link #consumed} and {@link #produced}.
     */
    public static native long connRead(long conn, Callbacks callbacks,
            ByteBuffer srcDirect, byte[] srcArray, int srcOff, int srcLen,
            ByteBuffer dstDirect, byte[] dstArray, int dstOff, int dstLen) throws SSLException;

    /**
     * Encrypts application data into at most one record. Returns a packed result whose
     * consumed count is the number of plaintext bytes taken from the source.
     */
    public static native long connWrite(long conn, Callbacks callbacks,
            ByteBuffer srcDirect, byte[] srcArray, int srcOff, int srcLen) throws SSLException;

    /** Sends close_notify if it has not been sent yet. Returns a {@code STATUS_*} code. */
    public static native int connShutdown(long conn, Callbacks callbacks) throws SSLException;

    /**
     * Runs the DTLS retransmission timer.
     *
     * @return {@code true} if the timer had expired and the last flight was queued again
     */
    public static native boolean connDtlsHandleTimeout(long conn, Callbacks callbacks) throws SSLException;

    /** Returns the size of the next TLS record or DTLS datagram, or 0 if there is none. */
    public static native int connPendingOutbound(long conn);

    /**
     * Moves complete TLS records or one DTLS datagram to the destination.
     * Returns -1 if the first record or datagram does not fit.
     */
    public static native int connDrainOutbound(long conn,
            ByteBuffer dstDirect, byte[] dstArray, int dstOff, int dstLen);

    /** Returns the number of decrypted bytes that were not yet delivered by {@link #connRead}. */
    public static native int connPendingPlaintext(long conn);

    /** Returns whether received records are still buffered inside the record layer. */
    public static native boolean connHasBufferedInbound(long conn);

    // ---- connection state ------------------------------------------------------------------

    public static native int connGetVersion(long conn);

    public static native int connGetCipherSuite(long conn);

    /**
     * Returns the peer chain, leaf first, or {@code null} if the peer sent no certificate. For TLCP
     * and DTLCP these are the certificates as they were received, starting with the signing one. An
     * encryption certificate among them has not been verified if the connection does not use it.
     */
    public static native byte[][] connGetPeerCertificates(long conn);

    /** Returns the DER encoding of the local certificate currently selected, or {@code null}. */
    public static native byte[] connGetLocalCertificate(long conn);

    /** Returns the DER encoded CA names from the peer's CertificateRequest, or {@code null}. */
    public static native byte[][] connGetPeerCAList(long conn);

    public static native byte[] connGetAlpnSelected(long conn);

    public static native byte[] connGetSessionId(long conn);

    public static native boolean connIsSessionReused(long conn);

    public static native int connGetMaxWriteSize(long conn);

    // ---- sessions --------------------------------------------------------------------------

    public static native long sessionDup(long session);

    public static native void sessionFree(long session);

    public static native boolean sessionIsResumable(long session);
}
