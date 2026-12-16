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
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.StandardConstants;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

import org.openhitls.crypto.jce.provider.HiTls4jProvider;

/**
 * Certificates for the JSSE tests, issued on the fly with the JDK's own providers:
 * a root, one intermediate per key type and end entity certificates below them.
 */
final class TestPki {
    static final char[] PASSWORD = "changeit".toCharArray();
    static final String EC = "EC";
    static final String RSA = "RSA";
    /** Parameter sets of ML-DSA (FIPS 204); see {@link #hasMlDsa()}. */
    static final String ML_DSA_44 = "ML-DSA-44";
    static final String ML_DSA_65 = "ML-DSA-65";
    static final String ML_DSA_87 = "ML-DSA-87";
    private static final String ML_DSA = "ML-DSA";

    private static final long HOUR = 3_600_000L;
    private static final long DAY = 24 * HOUR;
    private static final AtomicLong SERIAL = new AtomicLong(System.nanoTime() & 0xffffffffL);
    private static final Map<String, Object> CACHE = new HashMap<>();

    private TestPki() {
    }

    /** A CA: its key pair and the chain from its own certificate up to (excluding) the root. */
    static final class Authority {
        final String name;
        final KeyPair keyPair;
        final X509Certificate certificate;
        final X509Certificate[] chain;

        Authority(String name, KeyPair keyPair, X509Certificate certificate, X509Certificate[] chain) {
            this.name = name;
            this.keyPair = keyPair;
            this.certificate = certificate;
            this.chain = chain;
        }
    }

    /** A private key with its certificate chain, leaf first, root excluded. */
    static final class Identity {
        final PrivateKey key;
        final X509Certificate[] chain;

        Identity(PrivateKey key, X509Certificate[] chain) {
            this.key = key;
            this.chain = chain;
        }

        X509Certificate leaf() {
            return chain[0];
        }
    }

    // ---- well-known test material ------------------------------------------------------------

    static synchronized Authority root() {
        Authority root = (Authority) CACHE.get("root");
        if (root == null) {
            root = newRoot("hitls4j Test Root CA");
            CACHE.put("root", root);
        }
        return root;
    }

    /** A root nobody trusts. */
    static synchronized Authority otherRoot() {
        Authority root = (Authority) CACHE.get("otherRoot");
        if (root == null) {
            root = newRoot("hitls4j Other Root CA");
            CACHE.put("otherRoot", root);
        }
        return root;
    }

    static synchronized Authority intermediate(String keyAlgorithm) {
        String cacheKey = "intermediate-" + keyAlgorithm;
        Authority intermediate = (Authority) CACHE.get(cacheKey);
        if (intermediate == null) {
            Authority root = root();
            String name = "hitls4j Test " + keyAlgorithm + " Intermediate CA";
            KeyPair keyPair = generateKeyPair(keyAlgorithm);
            long now = System.currentTimeMillis();
            X509Certificate certificate = issueCertificate(name, keyPair.getPublic(), root.name,
                root.keyPair.getPrivate(), true, null, null, now - HOUR, now + DAY);
            intermediate = new Authority(name, keyPair, certificate, new X509Certificate[] {certificate});
            CACHE.put(cacheKey, intermediate);
        }
        return intermediate;
    }

    /** Server identity for {@code localhost}, 127.0.0.1 and ::1. */
    static synchronized Identity server(String keyAlgorithm) {
        String cacheKey = "server-" + keyAlgorithm;
        Identity identity = (Identity) CACHE.get(cacheKey);
        if (identity == null) {
            identity = issue(intermediate(keyAlgorithm), "localhost", keyAlgorithm,
                new String[] {"localhost", "*.test.hitls4j.example"}, new String[] {"127.0.0.1", "::1"}, true);
            CACHE.put(cacheKey, identity);
        }
        return identity;
    }

    /**
     * A self-signed leaf whose single iPAddress subject alternative name holds the name constraints
     * subnet form: eight octets, an address and a mask, which the certificate parser accepts and
     * turns into a string that is not an address literal. A hostile peer can present such a
     * certificate; the check has to reject it without resolving anything.
     */
    static synchronized X509Certificate serverWithSubnetSan() {
        X509Certificate cached = (X509Certificate) CACHE.get("subnet-san");
        if (cached == null) {
            KeyPair keyPair = generateKeyPair(EC);
            long now = System.currentTimeMillis();
            cached = issueCertificate("subnet", keyPair.getPublic(), "subnet", keyPair.getPrivate(), false,
                null, null, new byte[][] {{(byte) 0xC0, 0, 2, 0, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0}},
                now - HOUR, now + DAY);
            CACHE.put("subnet-san", cached);
        }
        return cached;
    }

    static synchronized Identity client(String keyAlgorithm) {
        String cacheKey = "client-" + keyAlgorithm;
        Identity identity = (Identity) CACHE.get(cacheKey);
        if (identity == null) {
            identity = issue(intermediate(keyAlgorithm), "hitls4j test client", keyAlgorithm, null, null, true);
            CACHE.put(cacheKey, identity);
        }
        return identity;
    }

    /** Server identity whose certificate expired yesterday. */
    static synchronized Identity expiredServer() {
        Identity identity = (Identity) CACHE.get("expired");
        if (identity == null) {
            identity = issue(intermediate(EC), "localhost", EC, new String[] {"localhost"}, null, false);
            CACHE.put("expired", identity);
        }
        return identity;
    }

    /** Server identity issued below {@link #otherRoot()}. */
    static synchronized Identity untrustedServer() {
        Identity identity = (Identity) CACHE.get("untrusted");
        if (identity == null) {
            identity = issue(otherRoot(), "localhost", EC, new String[] {"localhost"}, null, true);
            CACHE.put("untrusted", identity);
        }
        return identity;
    }

    // ---- issuing -----------------------------------------------------------------------------

    static Authority newRoot(String name) {
        KeyPair keyPair = generateKeyPair(EC);
        long now = System.currentTimeMillis();
        X509Certificate certificate = issueCertificate(name, keyPair.getPublic(), name, keyPair.getPrivate(), true,
            null, null, now - HOUR, now + DAY);
        return new Authority(name, keyPair, certificate, new X509Certificate[0]);
    }

    static Identity issue(Authority issuer, String commonName, String keyAlgorithm, String[] dnsNames,
            String[] ipAddresses, boolean valid) {
        KeyPair keyPair = generateKeyPair(keyAlgorithm);
        long now = System.currentTimeMillis();
        long notBefore = valid ? now - HOUR : now - 2 * DAY;
        long notAfter = valid ? now + DAY : now - DAY;
        X509Certificate leaf = issueCertificate(commonName, keyPair.getPublic(), issuer.name,
            issuer.keyPair.getPrivate(), false, dnsNames, ipAddresses, notBefore, notAfter);
        X509Certificate[] chain = new X509Certificate[issuer.chain.length + 1];
        chain[0] = leaf;
        System.arraycopy(issuer.chain, 0, chain, 1, issuer.chain.length);
        return new Identity(keyPair.getPrivate(), chain);
    }

    /**
     * Whether the runtime can make ML-DSA keys and certificates. The JCA of the JDK has ML-DSA from
     * Java 24 on, and some builds of older releases carry it too. The ML-DSA keys of this provider
     * have no PKCS #8 encoding and cannot be used for certificates.
     */
    static boolean hasMlDsa() {
        try {
            KeyPair keyPair = KeyPairGenerator.getInstance(ML_DSA_65).generateKeyPair();
            Signature.getInstance(ML_DSA);
            return "PKCS#8".equals(keyPair.getPrivate().getFormat())
                && "X.509".equals(keyPair.getPublic().getFormat());
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    static KeyPair generateKeyPair(String algorithm) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
            if (EC.equals(algorithm)) {
                generator.initialize(new ECGenParameterSpec("secp256r1"));
            } else if (RSA.equals(algorithm)) {
                generator.initialize(2048);
            }
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static X509Certificate issueCertificate(String subject, PublicKey subjectKey, String issuer,
            PrivateKey issuerKey, boolean ca, String[] dnsNames, String[] ipAddresses, long notBefore,
            long notAfter) {
        return issueCertificate(subject, subjectKey, issuer, issuerKey, ca, dnsNames, ipAddresses, null,
            notBefore, notAfter);
    }

    /**
     * The variant that can also place raw octets in an iPAddress subject alternative name: the
     * entries of {@code rawIpSans} are written as they are, without being looked at. That is how a
     * hostile certificate carries values that are not addresses — the name constraints subnet form,
     * which parses but whose string representation is not an address literal.
     */
    static X509Certificate issueCertificate(String subject, PublicKey subjectKey, String issuer,
            PrivateKey issuerKey, boolean ca, String[] dnsNames, String[] ipAddresses, byte[][] rawIpSans,
            long notBefore, long notAfter) {
        try {
            String signatureName;
            byte[] signatureAlgorithm;
            if (EC.equals(issuerKey.getAlgorithm())) {
                signatureName = "SHA256withECDSA";
                signatureAlgorithm = seq(oid("1.2.840.10045.4.3.2"));
            } else if (RSA.equals(issuerKey.getAlgorithm())) {
                signatureName = "SHA256withRSA";
                signatureAlgorithm = seq(oid("1.2.840.113549.1.1.11"), der(0x05, new byte[0]));
            } else {
                // ML-DSA: the signature is identified by the algorithm identifier of the key.
                signatureName = ML_DSA;
                signatureAlgorithm = keyAlgorithmIdentifier(issuerKey);
            }

            ByteArrayOutputStream extensions = new ByteArrayOutputStream();
            if (ca) {
                extensions.write(extension("2.5.29.19", true, seq(der(0x01, new byte[] {(byte) 0xff}))));
                // keyCertSign | cRLSign
                extensions.write(extension("2.5.29.15", true, der(0x03, new byte[] {0x01, 0x06})));
            } else if (!RSA.equals(subjectKey.getAlgorithm())) {
                // digitalSignature
                extensions.write(extension("2.5.29.15", true, der(0x03, new byte[] {0x07, (byte) 0x80})));
            } else {
                // digitalSignature | keyEncipherment
                extensions.write(extension("2.5.29.15", true, der(0x03, new byte[] {0x05, (byte) 0xa0})));
            }
            ByteArrayOutputStream names = new ByteArrayOutputStream();
            if (dnsNames != null) {
                for (String dnsName : dnsNames) {
                    names.write(der(0x82, dnsName.getBytes(StandardCharsets.US_ASCII)));
                }
            }
            if (ipAddresses != null) {
                for (String ipAddress : ipAddresses) {
                    names.write(der(0x87, java.net.InetAddress.getByName(ipAddress).getAddress()));
                }
            }
            if (rawIpSans != null) {
                for (byte[] rawIpSan : rawIpSans) {
                    names.write(der(0x87, rawIpSan));
                }
            }
            if (names.size() > 0) {
                extensions.write(extension("2.5.29.17", false, der(0x30, names.toByteArray())));
            }

            byte[] tbs = seq(
                der(0xa0, der(0x02, new byte[] {2})),
                der(0x02, BigInteger.valueOf(SERIAL.incrementAndGet()).toByteArray()),
                signatureAlgorithm,
                name(issuer),
                seq(utcTime(notBefore), utcTime(notAfter)),
                name(subject),
                subjectKey.getEncoded(),
                der(0xa3, der(0x30, extensions.toByteArray())));

            Signature signer = Signature.getInstance(signatureName);
            signer.initSign(issuerKey);
            signer.update(tbs);
            byte[] signature = signer.sign();
            byte[] bits = new byte[signature.length + 1];
            System.arraycopy(signature, 0, bits, 1, signature.length);

            byte[] encoded = seq(tbs, signatureAlgorithm, der(0x03, bits));
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(encoded));
        } catch (Exception e) {
            throw new IllegalStateException("Cannot issue test certificate for " + subject, e);
        }
    }

    // ---- JSSE plumbing -----------------------------------------------------------------------

    static KeyManager[] keyManagers(Identity... identities) {
        return keyManagers(KeyManagerFactory.getDefaultAlgorithm(), identities);
    }

    static KeyManager[] keyManagers(String algorithm, Identity... identities) {
        try {
            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            for (int i = 0; i < identities.length; i++) {
                keyStore.setKeyEntry("key" + i, identities[i].key, PASSWORD, identities[i].chain);
            }
            KeyManagerFactory factory = KeyManagerFactory.getInstance(algorithm);
            factory.init(keyStore, PASSWORD);
            return factory.getKeyManagers();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static TrustManager[] trustManagers(X509Certificate... roots) {
        try {
            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            for (int i = 0; i < roots.length; i++) {
                keyStore.setCertificateEntry("ca" + i, roots[i]);
            }
            TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init(keyStore);
            return factory.getTrustManagers();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Trust managers that accept everything issued below {@link #root()}. */
    static TrustManager[] trustRoot() {
        return trustManagers(root().certificate);
    }

    static SSLContext hitlsContext(String protocol, KeyManager[] keyManagers, TrustManager[] trustManagers) {
        return context(protocol, HiTls4jProvider.PROVIDER_NAME, keyManagers, trustManagers);
    }

    static SSLContext context(String protocol, String provider, KeyManager[] keyManagers,
            TrustManager[] trustManagers) {
        try {
            SSLContext context = SSLContext.getInstance(protocol, provider);
            context.init(keyManagers, trustManagers, null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Accepts every host name and remembers the one of the latest ClientHello it was asked about. */
    static final class RecordingSniMatcher extends SNIMatcher {
        volatile String seen;

        RecordingSniMatcher() {
            super(StandardConstants.SNI_HOST_NAME);
        }

        @Override
        public boolean matches(SNIServerName serverName) {
            seen = new String(serverName.getEncoded(), StandardCharsets.US_ASCII);
            return true;
        }
    }

    /** Trust manager that counts how often it is consulted before delegating. */
    static final class CountingTrustManager extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager delegate;
        final AtomicInteger serverChecks = new AtomicInteger();
        final AtomicInteger clientChecks = new AtomicInteger();

        CountingTrustManager(TrustManager[] trustManagers) {
            this.delegate = (X509ExtendedTrustManager) trustManagers[0];
        }

        TrustManager[] asArray() {
            return new TrustManager[] {this};
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            clientChecks.incrementAndGet();
            delegate.checkClientTrusted(chain, authType, socket);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            serverChecks.incrementAndGet();
            delegate.checkServerTrusted(chain, authType, socket);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            clientChecks.incrementAndGet();
            delegate.checkClientTrusted(chain, authType, engine);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            serverChecks.incrementAndGet();
            delegate.checkServerTrusted(chain, authType, engine);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            clientChecks.incrementAndGet();
            delegate.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            serverChecks.incrementAndGet();
            delegate.checkServerTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return delegate.getAcceptedIssuers();
        }
    }

    /** Plain (not extended) trust manager: endpoint identification is then up to the provider. */
    static TrustManager[] plainTrustManagers(TrustManager[] trustManagers) {
        final X509TrustManager delegate = (X509TrustManager) trustManagers[0];
        return new TrustManager[] {new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                delegate.checkClientTrusted(chain, authType);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                delegate.checkServerTrusted(chain, authType);
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return delegate.getAcceptedIssuers();
            }
        }};
    }

    /** Plain trust manager that counts how often it is consulted before delegating. */
    static final class CountingPlainTrustManager implements X509TrustManager {
        private final X509TrustManager delegate;
        final AtomicInteger serverChecks = new AtomicInteger();

        CountingPlainTrustManager(TrustManager[] trustManagers) {
            this.delegate = (X509TrustManager) trustManagers[0];
        }

        TrustManager[] asArray() {
            return new TrustManager[] {this};
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            delegate.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            serverChecks.incrementAndGet();
            delegate.checkServerTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return delegate.getAcceptedIssuers();
        }
    }

    // ---- DER ---------------------------------------------------------------------------------

    /** The AlgorithmIdentifier of a PKCS #8 encoded key: the element after the version. */
    private static byte[] keyAlgorithmIdentifier(PrivateKey key) {
        byte[] encoded = key.getEncoded();
        int at = 1 + lengthOctets(encoded, 1);
        at += 1 + lengthOctets(encoded, at + 1) + contentLength(encoded, at + 1);
        int end = at + 1 + lengthOctets(encoded, at + 1) + contentLength(encoded, at + 1);
        return java.util.Arrays.copyOfRange(encoded, at, end);
    }

    private static int lengthOctets(byte[] der, int at) {
        return (der[at] & 0x80) == 0 ? 1 : 1 + (der[at] & 0x7f);
    }

    private static int contentLength(byte[] der, int at) {
        if ((der[at] & 0x80) == 0) {
            return der[at];
        }
        int length = 0;
        for (int i = 1; i <= (der[at] & 0x7f); i++) {
            length = (length << 8) | (der[at + i] & 0xff);
        }
        return length;
    }

    private static byte[] extension(String oid, boolean critical, byte[] value) {
        return critical ? seq(oid(oid), der(0x01, new byte[] {(byte) 0xff}), der(0x04, value))
            : seq(oid(oid), der(0x04, value));
    }

    private static byte[] name(String commonName) {
        return seq(
            der(0x31, seq(oid("2.5.4.10"), der(0x0c, "hitls4j".getBytes(StandardCharsets.UTF_8)))),
            der(0x31, seq(oid("2.5.4.3"), der(0x0c, commonName.getBytes(StandardCharsets.UTF_8)))));
    }

    private static byte[] utcTime(long millis) {
        SimpleDateFormat format = new SimpleDateFormat("yyMMddHHmmss'Z'");
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return der(0x17, format.format(new Date(millis)).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] oid(String dotted) {
        String[] parts = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Integer.parseInt(parts[0]) * 40 + Integer.parseInt(parts[1]));
        for (int i = 2; i < parts.length; i++) {
            long value = Long.parseLong(parts[i]);
            int shift = 63;
            while (shift > 0 && (value >>> shift) == 0) {
                shift -= 7;
            }
            for (; shift > 0; shift -= 7) {
                out.write((int) ((value >>> shift) & 0x7f) | 0x80);
            }
            out.write((int) (value & 0x7f));
        }
        return der(0x06, out.toByteArray());
    }

    private static byte[] seq(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return der(0x30, out.toByteArray());
    }

    private static byte[] der(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int length = content.length;
        if (length < 0x80) {
            out.write(length);
        } else if (length < 0x100) {
            out.write(0x81);
            out.write(length);
        } else if (length < 0x10000) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length);
        } else {
            out.write(0x83);
            out.write(length >>> 16);
            out.write(length >>> 8);
            out.write(length);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }
}
