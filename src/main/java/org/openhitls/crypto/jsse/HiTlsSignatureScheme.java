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

import java.security.AlgorithmConstraints;
import java.security.AlgorithmParameters;
import java.security.CryptoPrimitive;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.net.ssl.SSLHandshakeException;

import org.openhitls.crypto.jce.util.ECUtil;

/** Names in openHiTLS preference order and their JCA signature algorithms. */
final class HiTlsSignatureScheme {
    private static final Set<CryptoPrimitive> SIGNATURE = Collections.singleton(CryptoPrimitive.SIGNATURE);
    private static final HiTlsSignatureScheme[] SCHEMES = {
        new HiTlsSignatureScheme(0x0904, "mldsa44", "ML-DSA", "ML-DSA-44"),
        new HiTlsSignatureScheme(0x0905, "mldsa65", "ML-DSA", "ML-DSA-65"),
        new HiTlsSignatureScheme(0x0906, "mldsa87", "ML-DSA", "ML-DSA-87"),
        new HiTlsSignatureScheme(0x0403, "ecdsa_secp256r1_sha256", "EC", "SHA256withECDSA", "secp256r1", null),
        new HiTlsSignatureScheme(0x0503, "ecdsa_secp384r1_sha384", "EC", "SHA384withECDSA", "secp384r1", null),
        new HiTlsSignatureScheme(0x0603, "ecdsa_secp521r1_sha512", "EC", "SHA512withECDSA", "secp521r1", null),
        new HiTlsSignatureScheme(0x0807, "ed25519", "EdDSA", "Ed25519"),
        new HiTlsSignatureScheme(0x0708, "sm2_sm3", "EC", "SM3withSM2", "curveSM2", null),
        new HiTlsSignatureScheme(0x0809, "rsa_pss_pss_sha256", "RSASSA-PSS", "RSASSA-PSS", null, "SHA-256"),
        new HiTlsSignatureScheme(0x080a, "rsa_pss_pss_sha384", "RSASSA-PSS", "RSASSA-PSS", null, "SHA-384"),
        new HiTlsSignatureScheme(0x080b, "rsa_pss_pss_sha512", "RSASSA-PSS", "RSASSA-PSS", null, "SHA-512"),
        new HiTlsSignatureScheme(0x0804, "rsa_pss_rsae_sha256", "RSA", "RSASSA-PSS", null, "SHA-256"),
        new HiTlsSignatureScheme(0x0805, "rsa_pss_rsae_sha384", "RSA", "RSASSA-PSS", null, "SHA-384"),
        new HiTlsSignatureScheme(0x0806, "rsa_pss_rsae_sha512", "RSA", "RSASSA-PSS", null, "SHA-512"),
        new HiTlsSignatureScheme(0x0401, "rsa_pkcs1_sha256", "RSA", "SHA256withRSA"),
        new HiTlsSignatureScheme(0x0501, "rsa_pkcs1_sha384", "RSA", "SHA384withRSA"),
        new HiTlsSignatureScheme(0x0601, "rsa_pkcs1_sha512", "RSA", "SHA512withRSA"),
        new HiTlsSignatureScheme(0x0303, "ecdsa_sha224", "EC", "SHA224withECDSA"),
        new HiTlsSignatureScheme(0x0203, "ecdsa_sha1", "EC", "SHA1withECDSA"),
        new HiTlsSignatureScheme(0x0301, "rsa_pkcs1_sha224", "RSA", "SHA224withRSA"),
        new HiTlsSignatureScheme(0x0201, "rsa_pkcs1_sha1", "RSA", "SHA1withRSA"),
        new HiTlsSignatureScheme(0x0302, "dsa_sha224", "DSA", "SHA224withDSA"),
        new HiTlsSignatureScheme(0x0402, "dsa_sha256", "DSA", "SHA256withDSA"),
        new HiTlsSignatureScheme(0x0502, "dsa_sha384", "DSA", "SHA384withDSA"),
        new HiTlsSignatureScheme(0x0602, "dsa_sha512", "DSA", "SHA512withDSA"),
        new HiTlsSignatureScheme(0x0202, "dsa_sha1", "DSA", "SHA1withDSA"),
    };

    private static final Map<Integer, HiTlsSignatureScheme> BY_ID = new HashMap<>();

    static {
        for (HiTlsSignatureScheme scheme : SCHEMES) {
            BY_ID.put(scheme.id, scheme);
        }
    }

    private final int id;
    private final String name;
    private final String keyAlgorithm;
    private final String algorithm;
    private final String curve;
    private final String pssDigest;
    private final List<String> components;

    private HiTlsSignatureScheme(int id, String name, String keyAlgorithm, String algorithm) {
        this(id, name, keyAlgorithm, algorithm, null, null);
    }

    private HiTlsSignatureScheme(int id, String name, String keyAlgorithm, String algorithm, String curve,
            String pssDigest) {
        this.id = id;
        this.name = name;
        this.keyAlgorithm = keyAlgorithm;
        this.algorithm = algorithm;
        this.curve = curve;
        this.pssDigest = pssDigest;
        this.components = DisabledAlgorithms.signatureNames(algorithm);
    }

    static String[] peerAlgorithms(byte[] schemes) {
        Set<String> names = new LinkedHashSet<>();
        for (int i = 0; i + 1 < schemes.length; i += 2) {
            int id = ((schemes[i] & 0xff) << 8) | (schemes[i + 1] & 0xff);
            HiTlsSignatureScheme scheme = BY_ID.get(id);
            if (scheme != null) {
                names.add(scheme.algorithm);
            } else if (id == 0x0808) {
                names.add("Ed448");
            }
        }
        return names.toArray(new String[0]);
    }

    static Set<String> clientKeyTypes(int[] shared) {
        Set<String> types = new LinkedHashSet<>();
        for (int id : shared) {
            HiTlsSignatureScheme scheme = BY_ID.get(id);
            if (scheme != null) {
                types.add(scheme.keyAlgorithm);
                if ("Ed25519".equals(scheme.algorithm)) {
                    types.add("Ed25519");
                }
            }
        }
        // Keep ML-DSA after the classical key types.
        if (types.remove("ML-DSA")) {
            types.add("ML-DSA");
        }
        return types;
    }

    static boolean supportsClientCurve(int[] shared, ECPublicKey key) {
        String curve;
        try {
            curve = ECUtil.getCurveName(key.getParams());
        } catch (IllegalArgumentException e) {
            return false;
        }
        for (int id : shared) {
            HiTlsSignatureScheme scheme = BY_ID.get(id);
            if (scheme != null && curve.equals(scheme.curve)) {
                return true;
            }
        }
        return false;
    }

    static final class Selection {
        /** Null keeps the stack defaults when no handshake scheme was excluded. */
        private final String[] handshake;
        private final String[] certificates;

        private Selection(List<String> handshake, Set<String> certificates) {
            this.handshake = handshake.size() == SCHEMES.length ? null : handshake.toArray(new String[0]);
            this.certificates = certificates.toArray(new String[0]);
        }

        String[] handshakeSchemes() {
            return handshake == null ? null : handshake.clone();
        }

        String[] certificateAlgorithms() {
            return certificates.clone();
        }

        /** Whether SM3withSM2 can be used, which is the only signature algorithm of TLCP. */
        boolean permitsSm2() {
            return handshake == null || Arrays.asList(handshake).contains("sm2_sm3");
        }

        void checkChain(X509Certificate[] chain, X509Certificate[] anchors) throws CertificateException {
            for (int i = DisabledAlgorithms.lastUntrusted(chain, anchors); i >= 0; i--) {
                String signature = DisabledAlgorithms.signatureName(chain[i]);
                if (!supports(signature)) {
                    throw new CertificateException("No permitted signature scheme for certificate: " + signature);
                }
            }
        }

        private boolean supports(String signature) {
            for (String algorithm : certificates) {
                if (algorithm.equalsIgnoreCase(signature)) {
                    return true;
                }
            }
            return false;
        }
    }

    static Selection select(DisabledAlgorithms.Parsed policy, AlgorithmConstraints constraints)
            throws SSLHandshakeException {
        List<String> handshake = new ArrayList<>();
        Set<String> certificates = new LinkedHashSet<>();
        for (HiTlsSignatureScheme scheme : SCHEMES) {
            if (!scheme.permittedBy(policy) || (constraints != null && !scheme.permittedBy(constraints))) {
                continue;
            }
            if (!policy.disablesSignature(scheme.name, scheme.keyAlgorithm, scheme.algorithm, true)) {
                handshake.add(scheme.name);
            }
            if (!policy.disablesSignature(scheme.name, scheme.keyAlgorithm, scheme.algorithm, false)) {
                certificates.add(scheme.algorithm);
                if ("Ed25519".equals(scheme.algorithm)) {
                    certificates.add("EdDSA");
                }
            }
        }
        if (handshake.isEmpty()) {
            throw new SSLHandshakeException("No signature scheme permitted by jdk.tls.disabledAlgorithms"
                + " or AlgorithmConstraints");
        }
        return new Selection(handshake, certificates);
    }

    private boolean permittedBy(DisabledAlgorithms.Parsed policy) {
        if (policy.disables(name) || policy.disables(keyAlgorithm)
                || (curve != null && !policy.permitsSigningCurve(curve))) {
            return false;
        }
        // Only unscoped property entries also match a signature's components.
        for (String component : components) {
            if (policy.disables(component)) {
                return false;
            }
        }
        return true;
    }

    private boolean permittedBy(AlgorithmConstraints constraints) {
        if (!constraints.permits(SIGNATURE, name, null) || !constraints.permits(SIGNATURE, keyAlgorithm, null)) {
            return false;
        }
        AlgorithmParameters parameters = null;
        if (pssDigest != null) {
            try {
                parameters = pssParameters(pssDigest);
            } catch (GeneralSecurityException e) {
                // The runtime cannot present these PSS parameters to the constraint.
                return false;
            }
        }
        return constraints.permits(SIGNATURE, algorithm, parameters)
            && (curve == null || HiTlsNamedGroup.permitsCurve(constraints, curve));
    }

    private static AlgorithmParameters pssParameters(String digest) throws GeneralSecurityException {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("RSASSA-PSS");
        int saltLength = Integer.parseInt(digest.substring(4)) / 8;
        parameters.init(new PSSParameterSpec(digest, "MGF1", new MGF1ParameterSpec(digest), saltLength, 1));
        return parameters;
    }
}
