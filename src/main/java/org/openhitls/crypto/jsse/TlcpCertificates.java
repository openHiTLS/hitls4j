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

import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import javax.net.ssl.X509KeyManager;

import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.util.ECUtil;

/**
 * The certificates of TLCP and DTLCP. Each side has two with different SM2 keys: the signing
 * certificate authenticates it, the encryption certificate serves the key exchange. The key usage
 * extension tells them apart and must be present.
 *
 * <p>A Certificate message holds the signing certificate, the encryption certificate and the CA
 * certificates of both, in this order. Sessions report certificates in the same order.</p>
 */
final class TlcpCertificates {
    private static final int DIGITAL_SIGNATURE = 0;
    private static final int NON_REPUDIATION = 1;
    private static final int KEY_ENCIPHERMENT = 2;
    private static final int DATA_ENCIPHERMENT = 3;
    private static final int KEY_AGREEMENT = 4;

    private TlcpCertificates() {
    }

    private static boolean hasUsage(X509Certificate certificate, int... bits) {
        boolean[] usage = certificate.getKeyUsage();
        if (usage != null) {
            for (int bit : bits) {
                if (bit < usage.length && usage[bit]) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean canSign(X509Certificate certificate) {
        return hasUsage(certificate, DIGITAL_SIGNATURE, NON_REPUDIATION);
    }

    static boolean canEncrypt(X509Certificate certificate) {
        return hasUsage(certificate, KEY_ENCIPHERMENT, DATA_ENCIPHERMENT, KEY_AGREEMENT);
    }

    private static boolean hasSm2Key(X509Certificate certificate) {
        PublicKey key = certificate.getPublicKey();
        try {
            return key instanceof ECPublicKey
                && "sm2p256v1".equals(ECUtil.getCurveName(((ECPublicKey) key).getParams()));
        } catch (IllegalArgumentException e) {
            // a curve this provider does not have
            return false;
        }
    }

    private static boolean sameKey(X509Certificate first, X509Certificate second) {
        return ((ECPublicKey) first.getPublicKey()).getW().equals(((ECPublicKey) second.getPublicKey()).getW());
    }

    private static boolean issuedBy(X509Certificate certificate, X509Certificate issuer) {
        if (!certificate.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
            return false;
        }
        try {
            certificate.verify(issuer.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            // CAs with different keys may share a name.
            return false;
        }
    }

    // ---- certificates of the peer ------------------------------------------------------------

    /**
     * Checks that the key of a peer's encryption certificate is an SM2 key of its own. The stack
     * finds this certificate by its key usage and does not look at the key.
     */
    static void checkEncryption(X509Certificate signing, X509Certificate encryption) throws CertificateException {
        if (!hasSm2Key(encryption)) {
            throw new CertificateException("The encryption certificate of the peer has no SM2 key");
        }
        if (sameKey(signing, encryption)) {
            throw new CertificateException("The signing and the encryption certificate of the peer have the same key");
        }
    }

    /** The authType under which the JDK's trust manager accepts a certificate that cannot sign. */
    static String encryptionAuthType(X509Certificate encryption) {
        return hasUsage(encryption, KEY_AGREEMENT) ? "ECDH_ECDSA" : "RSA";
    }

    /**
     * Returns whether an encryption certificate can be trusted because the signing certificate is:
     * the CA that issued the one has issued the other. It is also trusted if it is an anchor itself.
     *
     * @param signing the accepted chain of the signing certificate
     * @param anchors the accepted issuers of the trust manager, may be null
     */
    static boolean sharesIssuer(X509Certificate[] signing, X509Certificate encryption, X509Certificate[] anchors) {
        List<X509Certificate> candidates = new ArrayList<>();
        if (anchors != null) {
            candidates.addAll(Arrays.asList(anchors));
            if (candidates.contains(encryption)) {
                return true;
            }
        }
        candidates.addAll(Arrays.asList(signing).subList(1, signing.length));
        for (X509Certificate candidate : candidates) {
            if (issuedBy(signing[0], candidate) && issuedBy(encryption, candidate)) {
                return true;
            }
        }
        return false;
    }

    /** Puts an encryption certificate where a session reports it: right after the signing certificate. */
    static X509Certificate[] withEncryption(X509Certificate[] signing, X509Certificate encryption) {
        List<X509Certificate> certificates = new ArrayList<>(Arrays.asList(signing));
        certificates.add(1, encryption);
        return certificates.toArray(new X509Certificate[0]);
    }

    /**
     * Turns the certificates a peer has sent into what a session reports.
     *
     * @param received the certificates in the order they came
     * @param checked whether the connection used and therefore checked the encryption certificate;
     *                otherwise it is left out
     */
    static X509Certificate[] reported(X509Certificate[] received, boolean checked) {
        // openHiTLS takes the last certificate that can encrypt for the encryption certificate.
        for (int i = received.length - 1; i > 0; i--) {
            if (canEncrypt(received[i])) {
                List<X509Certificate> signing = new ArrayList<>(Arrays.asList(received));
                X509Certificate encryption = signing.remove(i);
                X509Certificate[] chain = signing.toArray(new X509Certificate[0]);
                return checked ? withEncryption(chain, encryption) : chain;
            }
        }
        return received;
    }

    /** Splits reported certificates into the chain of the signing and the one of the encryption certificate. */
    static X509Certificate[][] chains(X509Certificate[] reported) {
        if (reported == null || reported.length < 2 || !canEncrypt(reported[1]) || issuedBy(reported[0], reported[1])) {
            return new X509Certificate[][] {reported};
        }
        List<X509Certificate> signing = new ArrayList<>(Arrays.asList(reported));
        signing.remove(1);
        return new X509Certificate[][] {signing.toArray(new X509Certificate[0]),
            Arrays.copyOfRange(reported, 1, reported.length)};
    }

    /**
     * Explains a certificate that cannot be parsed. The JDK asks only the first provider with EC
     * parameters to read the curve of a key, and its own does not know SM2.
     */
    static CertificateException parseFailure(CertificateException failure) {
        try {
            String first = AlgorithmParameters.getInstance("EC").getProvider().getName();
            if (!HiTls4jProvider.PROVIDER_NAME.equals(first)) {
                return new CertificateException("Cannot parse a certificate of the peer. SM2 certificates need the "
                    + HiTls4jProvider.PROVIDER_NAME + " provider ahead of " + first
                    + " in the list of security providers: " + failure.getMessage(), failure);
            }
        } catch (NoSuchAlgorithmException e) {
            // no provider to blame
        }
        return failure;
    }

    // ---- certificates of this side -----------------------------------------------------------

    /** The certificates one side authenticates with. */
    static final class Pair {
        final String signingAlias;
        final X509Certificate[] signing;
        /** Null, like the chain, if a client has no encryption certificate. */
        final String encryptionAlias;
        final X509Certificate[] encryption;

        private Pair(Candidate signing, Candidate encryption) {
            this.signingAlias = signing.alias;
            this.signing = signing.chain;
            this.encryptionAlias = encryption == null ? null : encryption.alias;
            this.encryption = encryption == null ? null : encryption.chain;
        }

        /** The CA certificates of both chains. */
        List<X509Certificate> issuers() {
            Set<X509Certificate> issuers = new LinkedHashSet<>(Arrays.asList(signing).subList(1, signing.length));
            if (encryption != null) {
                issuers.addAll(Arrays.asList(encryption).subList(1, encryption.length));
            }
            return new ArrayList<>(issuers);
        }

        /** The certificates in the order of the Certificate message. */
        X509Certificate[] certificates() {
            List<X509Certificate> certificates = new ArrayList<>();
            certificates.add(signing[0]);
            if (encryption != null) {
                certificates.add(encryption[0]);
            }
            certificates.addAll(issuers());
            return certificates.toArray(new X509Certificate[0]);
        }
    }

    private static final class Candidate {
        final String alias;
        final X509Certificate[] chain;
        final X509Certificate leaf;
        final boolean chosen;
        final boolean valid;

        Candidate(String alias, X509Certificate[] chain, boolean chosen) {
            this.alias = alias;
            this.chain = chain;
            this.leaf = chain[0];
            this.chosen = chosen;
            boolean current = true;
            try {
                leaf.checkValidity();
            } catch (CertificateException e) {
                current = false;
            }
            this.valid = current;
        }
    }

    /**
     * Finds the signing and the encryption certificate among the EC keys of a key manager, which
     * can choose one alias but knows nothing of pairs. Valid certificates come first, then those
     * that belong together by issuer or subject, then the alias the key manager chose: a key
     * manager that looks at the server name decides between pairs, and one that names just any
     * EC key does not break a pair up.
     *
     * @param chosen the alias the key manager chose for this connection
     * @param aliases all aliases it has for EC keys, may be null
     * @param signingOnly whether a signing certificate alone will do
     * @return the certificates, or null if there are no suitable ones
     */
    static Pair select(X509KeyManager keyManager, String chosen, String[] aliases, boolean signingOnly) {
        Set<String> names = new LinkedHashSet<>();
        names.add(chosen);
        if (aliases != null) {
            names.addAll(Arrays.asList(aliases));
        }
        List<Candidate> signing = new ArrayList<>();
        List<Candidate> encryption = new ArrayList<>();
        for (String alias : names) {
            X509Certificate[] chain = alias == null ? null : keyManager.getCertificateChain(alias);
            if (chain == null || chain.length == 0 || !hasSm2Key(chain[0])) {
                continue;
            }
            Candidate candidate = new Candidate(alias, chain, alias.equals(chosen));
            if (canSign(candidate.leaf)) {
                signing.add(candidate);
            }
            if (canEncrypt(candidate.leaf)) {
                encryption.add(candidate);
            }
        }
        Pair best = null;
        int bestRank = -1;
        for (Candidate signer : signing) {
            for (Candidate encrypter : encryption) {
                int rank = sameKey(signer.leaf, encrypter.leaf) ? -1 : rank(signer, encrypter);
                if (rank > bestRank) {
                    best = new Pair(signer, encrypter);
                    bestRank = rank;
                }
            }
        }
        if (best == null && signingOnly) {
            for (Candidate signer : signing) {
                int rank = (signer.valid ? 2 : 0) + (signer.chosen ? 1 : 0);
                if (rank > bestRank) {
                    best = new Pair(signer, null);
                    bestRank = rank;
                }
            }
        }
        return best;
    }

    private static int rank(Candidate signer, Candidate encrypter) {
        X509Certificate first = signer.leaf;
        X509Certificate second = encrypter.leaf;
        boolean sameIssuer = first.getIssuerX500Principal().equals(second.getIssuerX500Principal());
        boolean sameSubject = first.getSubjectX500Principal().equals(second.getSubjectX500Principal());
        int rank = signer.valid && encrypter.valid ? 16 : 0;
        rank += sameIssuer || sameSubject ? 8 : 0;
        rank += signer.chosen || encrypter.chosen ? 4 : 0;
        rank += sameIssuer && sameSubject ? 2 : 0;
        // A key usage that names one role only is a better match than one that names both.
        rank += !canEncrypt(first) && !canSign(second) ? 1 : 0;
        return rank;
    }
}
