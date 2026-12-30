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
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;

import org.junit.rules.ExternalResource;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

/**
 * SM2 certificates for the TLCP and DTLCP tests: a root, an intermediate, and pairs of a signing
 * and an encryption certificate below it, all signed with SM3withSM2.
 */
final class TlcpPki {
    static final String HITLS = HiTls4jProvider.PROVIDER_NAME;

    /** Key usage bits as they are encoded. */
    static final int DIGITAL_SIGNATURE = 0x80;
    static final int NON_REPUDIATION = 0x40;
    static final int KEY_ENCIPHERMENT = 0x20;
    static final int DATA_ENCIPHERMENT = 0x10;
    static final int KEY_AGREEMENT = 0x08;
    private static final int CERTIFICATE_AND_CRL_SIGN = 0x06;

    static final int SIGN = DIGITAL_SIGNATURE | NON_REPUDIATION;
    static final int ENCRYPT = KEY_ENCIPHERMENT | DATA_ENCIPHERMENT | KEY_AGREEMENT;
    /** Leaves the key usage extension out. */
    static final int NO_KEY_USAGE = 0;

    private static final long HOUR = 3_600_000L;
    private static final long DAY = 24 * HOUR;
    private static final AtomicLong SERIAL = new AtomicLong(System.nanoTime() & 0xffffffffL);
    private static final Map<String, Object> CACHE = new HashMap<>();

    private TlcpPki() {
    }

    /**
     * Puts HITLS4J first in the provider list while a test class runs. The JDK reads SM2
     * certificates only then. All test classes share one JVM, so the order is restored.
     */
    static ExternalResource providerFirst() {
        return new ExternalResource() {
            private Provider provider;
            private int position;

            @Override
            protected void before() {
                // Class rules run ahead of the @BeforeClass method that registers the provider.
                BaseTest.loadNativeLibraries();
                provider = Security.getProvider(HITLS);
                position = Arrays.asList(Security.getProviders()).indexOf(provider) + 1;
                Security.removeProvider(HITLS);
                Security.insertProviderAt(provider, 1);
            }

            @Override
            protected void after() {
                Security.removeProvider(HITLS);
                Security.insertProviderAt(provider, position);
            }
        };
    }

    /** The two identities of one side. */
    static final class Pair {
        final TestPki.Identity signing;
        final TestPki.Identity encryption;

        Pair(TestPki.Identity signing, TestPki.Identity encryption) {
            this.signing = signing;
            this.encryption = encryption;
        }

        TestPki.Identity[] both() {
            return new TestPki.Identity[] {signing, encryption};
        }

        /** What a session reports: signing certificate, encryption certificate, CA certificates. */
        X509Certificate[] certificates() {
            X509Certificate[] all = new X509Certificate[signing.chain.length + 1];
            all[0] = signing.leaf();
            all[1] = encryption.leaf();
            System.arraycopy(signing.chain, 1, all, 2, signing.chain.length - 1);
            return all;
        }
    }

    // ---- well-known test material ------------------------------------------------------------

    static synchronized TestPki.Authority root() {
        return cachedRoot("hitls4j SM2 Root CA");
    }

    /** A root nobody trusts. */
    static synchronized TestPki.Authority otherRoot() {
        return cachedRoot("hitls4j Other SM2 Root CA");
    }

    private static TestPki.Authority cachedRoot(String name) {
        TestPki.Authority root = (TestPki.Authority) CACHE.get(name);
        if (root == null) {
            KeyPair keyPair = generateKeyPair();
            long now = System.currentTimeMillis();
            X509Certificate certificate = issueCertificate(name, keyPair.getPublic(), name, keyPair, true,
                CERTIFICATE_AND_CRL_SIGN, now - HOUR, now + DAY);
            root = new TestPki.Authority(name, keyPair, certificate, new X509Certificate[0]);
            CACHE.put(name, root);
        }
        return root;
    }

    static synchronized TestPki.Authority intermediate() {
        TestPki.Authority intermediate = (TestPki.Authority) CACHE.get("intermediate");
        if (intermediate == null) {
            intermediate = newIntermediate("hitls4j SM2 Intermediate CA", root());
            CACHE.put("intermediate", intermediate);
        }
        return intermediate;
    }

    static TestPki.Authority newIntermediate(String name, TestPki.Authority issuer) {
        return newAuthority(name, issuer, CERTIFICATE_AND_CRL_SIGN);
    }

    static TestPki.Authority newAuthority(String name, TestPki.Authority issuer, int keyUsage) {
        KeyPair keyPair = generateKeyPair();
        long now = System.currentTimeMillis();
        X509Certificate certificate = issueCertificate(name, keyPair.getPublic(), issuer.name, issuer.keyPair, true,
            keyUsage, now - HOUR, now + DAY);
        X509Certificate[] chain = new X509Certificate[issuer.chain.length + 1];
        chain[0] = certificate;
        System.arraycopy(issuer.chain, 0, chain, 1, issuer.chain.length);
        return new TestPki.Authority(name, keyPair, certificate, chain);
    }

    /** Certificates of a server on {@code localhost}. */
    static synchronized Pair server() {
        return cachedPair("server", "localhost", "localhost");
    }

    static synchronized Pair client() {
        return cachedPair("client", "hitls4j TLCP client");
    }

    private static Pair cachedPair(String key, String commonName, String... dnsNames) {
        Pair pair = (Pair) CACHE.get(key);
        if (pair == null) {
            pair = pair(intermediate(), commonName, dnsNames);
            CACHE.put(key, pair);
        }
        return pair;
    }

    // ---- issuing -----------------------------------------------------------------------------

    static Pair pair(TestPki.Authority issuer, String commonName, String... dnsNames) {
        return new Pair(issue(issuer, commonName, SIGN, dnsNames), issue(issuer, commonName, ENCRYPT, dnsNames));
    }

    static TestPki.Identity issue(TestPki.Authority issuer, String commonName, int keyUsage, String... dnsNames) {
        return issue(issuer, commonName, keyUsage, true, dnsNames);
    }

    /** Issues a certificate for a new key; it expired yesterday if it is not {@code valid}. */
    static TestPki.Identity issue(TestPki.Authority issuer, String commonName, int keyUsage, boolean valid,
            String... dnsNames) {
        return issue(issuer, commonName, generateKeyPair(), keyUsage, valid, dnsNames);
    }

    static TestPki.Identity issue(TestPki.Authority issuer, String commonName, KeyPair keyPair, int keyUsage,
            boolean valid, String... dnsNames) {
        long now = System.currentTimeMillis();
        X509Certificate leaf = issueCertificate(commonName, keyPair.getPublic(), issuer.name, issuer.keyPair, false,
            keyUsage, valid ? now - HOUR : now - 2 * DAY, valid ? now + DAY : now - DAY, dnsNames);
        X509Certificate[] chain = new X509Certificate[issuer.chain.length + 1];
        chain[0] = leaf;
        System.arraycopy(issuer.chain, 0, chain, 1, issuer.chain.length);
        return new TestPki.Identity(keyPair.getPrivate(), chain);
    }

    /** Two certificates that are signed with their own keys. */
    static Pair selfSignedPair(String commonName, String... dnsNames) {
        return new Pair(selfSigned(commonName, SIGN, dnsNames), selfSigned(commonName, ENCRYPT, dnsNames));
    }

    private static TestPki.Identity selfSigned(String commonName, int keyUsage, String... dnsNames) {
        KeyPair keyPair = generateKeyPair();
        TestPki.Authority self = new TestPki.Authority(commonName, keyPair, null, new X509Certificate[0]);
        return issue(self, commonName, keyPair, keyUsage, true, dnsNames);
    }

    static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", HITLS);
            generator.initialize(new ECGenParameterSpec("sm2p256v1"));
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static X509Certificate issueCertificate(String subject, PublicKey subjectKey, String issuer,
            KeyPair issuerKey, boolean ca, int keyUsage, long notBefore, long notAfter, String... dnsNames) {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(encodeCertificate(subject, subjectKey, issuer, issuerKey, ca, keyUsage,
                    notBefore, notAfter, dnsNames)));
        } catch (CertificateException e) {
            throw new IllegalStateException("Cannot issue SM2 certificate for " + subject, e);
        }
    }

    /** A certificate the JDK has not seen yet. Its factory caches those it has parsed. */
    static byte[] encodedCertificate() {
        KeyPair keyPair = generateKeyPair();
        long now = System.currentTimeMillis();
        return encodeCertificate("unparsed", keyPair.getPublic(), "unparsed", keyPair, false, SIGN, now, now + DAY);
    }

    private static byte[] encodeCertificate(String subject, PublicKey subjectKey, String issuer,
            KeyPair issuerKey, boolean ca, int keyUsage, long notBefore, long notAfter, String... dnsNames) {
        try {
            ByteArrayOutputStream extensions = new ByteArrayOutputStream();
            if (ca) {
                extensions.write(TestPki.extension("2.5.29.19", true,
                    TestPki.seq(TestPki.der(0x01, new byte[] {(byte) 0xff}))));
            }
            if (keyUsage != NO_KEY_USAGE) {
                extensions.write(TestPki.extension("2.5.29.15", true, TestPki.der(0x03,
                    new byte[] {(byte) Integer.numberOfTrailingZeros(keyUsage), (byte) keyUsage})));
            }
            if (dnsNames.length > 0) {
                ByteArrayOutputStream names = new ByteArrayOutputStream();
                for (String dnsName : dnsNames) {
                    names.write(TestPki.der(0x82, dnsName.getBytes(StandardCharsets.US_ASCII)));
                }
                extensions.write(TestPki.extension("2.5.29.17", false, TestPki.der(0x30, names.toByteArray())));
            }
            byte[] algorithm = TestPki.seq(TestPki.oid("1.2.156.10197.1.501"));
            byte[] tbs = TestPki.seq(
                TestPki.der(0xa0, TestPki.der(0x02, new byte[] {2})),
                TestPki.der(0x02, BigInteger.valueOf(SERIAL.incrementAndGet()).toByteArray()),
                algorithm,
                TestPki.name(issuer),
                TestPki.seq(TestPki.utcTime(notBefore), TestPki.utcTime(notAfter)),
                TestPki.name(subject),
                subjectKey.getEncoded(),
                TestPki.der(0xa3, TestPki.der(0x30, extensions.toByteArray())));
            Signature signer = Signature.getInstance("SM3withSM2", HITLS);
            signer.initSign(issuerKey.getPrivate());
            signer.update(tbs);
            byte[] signature = signer.sign();
            byte[] bits = new byte[signature.length + 1];
            System.arraycopy(signature, 0, bits, 1, signature.length);
            return TestPki.seq(tbs, algorithm, TestPki.der(0x03, bits));
        } catch (Exception e) {
            throw new IllegalStateException("Cannot sign SM2 certificate for " + subject, e);
        }
    }

    // ---- JSSE plumbing -----------------------------------------------------------------------

    /** Trust managers that accept everything issued below {@link #root()}. */
    static TrustManager[] trustRoot() {
        return TestPki.trustManagers(root().certificate);
    }

    /** A context that trusts {@link #root()} and has the given certificates, if any. */
    static SSLContext context(String protocol, TestPki.Identity... identities) {
        return TestPki.hitlsContext(protocol, identities.length == 0 ? null : TestPki.keyManagers(identities),
            trustRoot());
    }
}
