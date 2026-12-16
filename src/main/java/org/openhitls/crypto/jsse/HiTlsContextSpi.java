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

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;

/**
 * {@code SSLContext} implementations backed by the openHiTLS protocol stack.
 *
 * <p>The TLS contexts provide engines and sockets, the DTLS contexts engines only. The
 * {@code SecureRandom} given to {@code init} is not used: openHiTLS draws from its own DRBG.</p>
 */
public abstract class HiTlsContextSpi extends SSLContextSpi {
    private final boolean dtls;
    private final String[] defaultProtocols;
    private volatile HiTlsContextData data;

    HiTlsContextSpi(boolean dtls, String[] defaultProtocols) {
        this.dtls = dtls;
        this.defaultProtocols = defaultProtocols;
    }

    /** "TLS": TLS 1.3 and TLS 1.2 enabled. */
    public static final class TLS extends HiTlsContextSpi {
        public TLS() {
            super(false, new String[] {HiTlsProtocol.TLS13, HiTlsProtocol.TLS12});
        }
    }

    /** "TLSv1.3": TLS 1.3 and TLS 1.2 enabled. */
    public static final class TLSv13 extends HiTlsContextSpi {
        public TLSv13() {
            super(false, new String[] {HiTlsProtocol.TLS13, HiTlsProtocol.TLS12});
        }
    }

    /** "TLSv1.2": only TLS 1.2 enabled; TLS 1.3 can be switched on through the enabled protocols. */
    public static final class TLSv12 extends HiTlsContextSpi {
        public TLSv12() {
            super(false, new String[] {HiTlsProtocol.TLS12});
        }
    }

    /** "DTLS": DTLS 1.3 and DTLS 1.2 enabled. */
    public static final class DTLS extends HiTlsContextSpi {
        public DTLS() {
            super(true, new String[] {HiTlsProtocol.DTLS13, HiTlsProtocol.DTLS12});
        }
    }

    /** "DTLSv1.3": DTLS 1.3 and DTLS 1.2 enabled. */
    public static final class DTLSv13 extends HiTlsContextSpi {
        public DTLSv13() {
            super(true, new String[] {HiTlsProtocol.DTLS13, HiTlsProtocol.DTLS12});
        }
    }

    /** "DTLSv1.2": only DTLS 1.2 enabled; DTLS 1.3 can be switched on through the enabled protocols. */
    public static final class DTLSv12 extends HiTlsContextSpi {
        public DTLSv12() {
            super(true, new String[] {HiTlsProtocol.DTLS12});
        }
    }

    /**
     * "Default": a TLS context that is ready to use. Keys come from the key store named by the
     * {@code javax.net.ssl.keyStore} system properties, trust anchors from the default trust
     * manager factory.
     */
    public static final class Default extends HiTlsContextSpi {
        public Default() throws GeneralSecurityException, IOException {
            super(false, new String[] {HiTlsProtocol.TLS13, HiTlsProtocol.TLS12});
            super.engineInit(defaultKeyManagers(), null, null);
        }

        @Override
        protected void engineInit(KeyManager[] keyManagers, TrustManager[] trustManagers, SecureRandom random)
                throws KeyManagementException {
            throw new KeyManagementException("The default SSLContext cannot be initialized again");
        }

        private static KeyManager[] defaultKeyManagers() throws GeneralSecurityException, IOException {
            String path = System.getProperty("javax.net.ssl.keyStore", "");
            String type = System.getProperty("javax.net.ssl.keyStoreType", KeyStore.getDefaultType());
            String provider = System.getProperty("javax.net.ssl.keyStoreProvider", "");
            String password = System.getProperty("javax.net.ssl.keyStorePassword", "");
            char[] passphrase = password.isEmpty() ? null : password.toCharArray();
            try {
                if (path.isEmpty()) {
                    return null;
                }
                KeyStore keyStore = provider.isEmpty() ? KeyStore.getInstance(type)
                        : KeyStore.getInstance(type, provider);
                if ("NONE".equals(path)) {
                    keyStore.load(null, passphrase);
                } else {
                    try (InputStream in = new FileInputStream(path)) {
                        keyStore.load(in, passphrase);
                    }
                }
                KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                factory.init(keyStore, passphrase);
                return factory.getKeyManagers();
            } finally {
                if (passphrase != null) {
                    Arrays.fill(passphrase, '\0');
                }
            }
        }
    }

    @Override
    protected void engineInit(KeyManager[] keyManagers, TrustManager[] trustManagers, SecureRandom random)
            throws KeyManagementException {
        X509KeyManager keyManager = null;
        if (keyManagers != null) {
            for (KeyManager candidate : keyManagers) {
                if (candidate instanceof X509KeyManager) {
                    keyManager = (X509KeyManager) candidate;
                    break;
                }
            }
        }
        if (keyManager == null) {
            keyManager = new NoKeyManager();
        }

        TrustManager[] effectiveTrustManagers = trustManagers;
        if (effectiveTrustManagers == null) {
            try {
                TrustManagerFactory factory =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                factory.init((KeyStore) null);
                effectiveTrustManagers = factory.getTrustManagers();
            } catch (GeneralSecurityException e) {
                throw new KeyManagementException("Cannot create the default trust manager", e);
            }
        }
        X509TrustManager trustManager = null;
        for (TrustManager candidate : effectiveTrustManagers) {
            if (candidate instanceof X509TrustManager) {
                trustManager = (X509TrustManager) candidate;
                break;
            }
        }
        if (trustManager == null) {
            trustManager = new NoTrustManager();
        }

        // Engines and sockets created before a repeated init keep the state they were created with.
        data = new HiTlsContextData(dtls, defaultProtocols, keyManager, trustManager);
    }

    private HiTlsContextData data() {
        HiTlsContextData current = data;
        if (current == null) {
            throw new IllegalStateException("SSLContext is not initialized");
        }
        return current;
    }

    @Override
    protected SSLSocketFactory engineGetSocketFactory() {
        if (dtls) {
            throw new UnsupportedOperationException("DTLS is available through SSLEngine only");
        }
        return new HiTlsSocketFactory(data());
    }

    @Override
    protected SSLServerSocketFactory engineGetServerSocketFactory() {
        if (dtls) {
            throw new UnsupportedOperationException("DTLS is available through SSLEngine only");
        }
        return new HiTlsServerSocketFactory(data());
    }

    @Override
    protected SSLEngine engineCreateSSLEngine() {
        HiTlsContextData current = data();
        return new HiTlsEngine(current, current.newParameters(), null, -1);
    }

    @Override
    protected SSLEngine engineCreateSSLEngine(String host, int port) {
        HiTlsContextData current = data();
        return new HiTlsEngine(current, current.newParameters(), host, port);
    }

    @Override
    protected SSLSessionContext engineGetServerSessionContext() {
        return data().serverSessionContext;
    }

    @Override
    protected SSLSessionContext engineGetClientSessionContext() {
        return data().clientSessionContext;
    }

    @Override
    protected SSLParameters engineGetDefaultSSLParameters() {
        return data().newParameters().toSSLParameters(null);
    }

    @Override
    protected SSLParameters engineGetSupportedSSLParameters() {
        return data().supportedParameters().toSSLParameters(null);
    }

    /** Key manager of a context that was initialized without keys. */
    private static final class NoKeyManager extends X509ExtendedKeyManager {
        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return null;
        }
    }

    /** Trust manager of a context that was given trust managers but none for X.509. */
    private static final class NoTrustManager implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("No X509TrustManager implementation available");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("No X509TrustManager implementation available");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
