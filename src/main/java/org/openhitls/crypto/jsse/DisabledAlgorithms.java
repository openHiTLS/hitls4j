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

import java.lang.reflect.Method;
import java.security.AlgorithmConstraints;
import java.security.CryptoPrimitive;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * What the security property {@code jdk.tls.disabledAlgorithms} rules out. A deployment that
 * hardens its JDK through that property expects every JSSE provider to obey it, so what it lists
 * takes precedence over what this provider enables by default or what the application asks for.
 *
 * <p>Names — the first word of each entry — rule protocols, cipher suites and named groups out of
 * what can be negotiated: an exact name, or a {@code *} pattern as the stock property does with
 * {@code TLS_RSA_*}. An {@code include <property>} entry pulls in another property at any depth.
 * An entry such as {@code EC keySize < 224} names no protocol, suite or group, but applies a key
 * size floor to the certificates of a chain, as below.</p>
 *
 * <p>For a plain {@code X509TrustManager}, which receives no handshake context, this class repeats
 * what SunJSSE adds when it wraps such a manager
 * ({@code AbstractTrustManagerWrapper.checkAlgorithmConstraints}): the chain is checked against
 * the property — the signature algorithm and its hash and key pieces, and the public key size —
 * and against the {@link AlgorithmConstraints} the application set through {@code SSLParameters}.
 * An {@code X509ExtendedTrustManager} receives the constraints itself and performs those checks on
 * its own. The scope here is this property: the {@code jdk.certpath.disabledAlgorithms} property
 * is the certificate path validator's domain and is not read. The property is read once when this
 * class is loaded.</p>
 */
final class DisabledAlgorithms {
    private static final String PROPERTY = "jdk.tls.disabledAlgorithms";

    private static final Set<CryptoPrimitive> SIGNATURE_ONLY =
        Collections.singleton(CryptoPrimitive.SIGNATURE);

    /**
     * The primitives a certificate key is checked against when the key usage extension is absent:
     * all of them, as SunJSSE assumes every bit set then. A constraint has to permit the key for
     * every one, so a constraint that allows signatures but not key agreement still rejects it.
     */
    private static final Set<CryptoPrimitive> ALL_KEY_USAGES = Collections.unmodifiableSet(
        java.util.EnumSet.of(CryptoPrimitive.SIGNATURE, CryptoPrimitive.KEY_ENCAPSULATION,
            CryptoPrimitive.PUBLIC_KEY_ENCRYPTION, CryptoPrimitive.KEY_AGREEMENT));

    private static volatile Parsed parsed = parse(read(PROPERTY));

    /** The names and the key size floors the property imposes, as one consistent unit. */
    static final class Parsed {
        final Set<String> names;
        final Map<String, Integer> keySizes;

        Parsed(Set<String> names, Map<String, Integer> keySizes) {
            this.names = names;
            this.keySizes = keySizes;
        }

        /** Returns whether an exact entry or a pattern of the property rules the name out. */
        boolean disables(String name) {
            if (name == null) {
                return false;
            }
            String upper = name.toUpperCase(Locale.ROOT);
            if (names.contains(upper)) {
                return true;
            }
            for (String entry : names) {
                if (entry.endsWith("*") && upper.startsWith(entry.substring(0, entry.length() - 1))) {
                    return true;
                }
            }
            return false;
        }
    }

    private DisabledAlgorithms() {
    }

    private static String read(String property) {
        try {
            return Security.getProperty(property);
        } catch (SecurityException e) {
            return null;
        }
    }

    /**
     * Parses the value of the property. An entry without a {@code keySize} expression contributes
     * its first word, upper-cased: the property is case-insensitive, while the names of protocols,
     * cipher suites and groups here are their standard spellings. An entry such as
     * {@code RSA keySize < 2048} contributes the minimum key size for that algorithm instead, and
     * an {@code include <property>} entry pulls in another property at any depth.
     */
    static Parsed parse(String value) {
        Set<String> names = new HashSet<>();
        Map<String, Integer> keySizes = new HashMap<>();
        collect(value, names, keySizes, new HashSet<String>());
        return new Parsed(names, keySizes);
    }

    private static void collect(String value, Set<String> names, Map<String, Integer> keySizes,
            Set<String> visited) {
        if (value == null || value.isEmpty()) {
            return;
        }
        for (String entry : value.split(",")) {
            String trimmed = entry.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] fields = trimmed.split("\\s+");
            if ("include".equalsIgnoreCase(fields[0]) && fields.length >= 2) {
                if (visited.add(fields[1])) {
                    collect(read(fields[1]), names, keySizes, visited);
                }
            } else if (fields.length == 4 && "keySize".equalsIgnoreCase(fields[1])
                    && ("<".equals(fields[2]) || "<=".equals(fields[2]))) {
                try {
                    int minimum = Integer.parseInt(fields[3]);
                    // "<= N" rules a key of exactly N bits out too, one more bit passes.
                    keySizes.put(fields[0].toUpperCase(Locale.ROOT),
                        "<=".equals(fields[2]) ? minimum + 1 : minimum);
                } catch (NumberFormatException e) {
                    names.add(fields[0].toUpperCase(Locale.ROOT));
                }
            } else {
                names.add(fields[0].toUpperCase(Locale.ROOT));
            }
        }
    }

    /** Returns whether an exact entry or a pattern of the property rules the name out. */
    static boolean disabled(String name) {
        return parsed.disables(name);
    }

    /** Returns a copy of {@code names} without the entries the property rules out, in order. */
    static String[] withoutDisabled(String[] names) {
        String[] copy = names.clone();
        boolean any = false;
        for (String name : copy) {
            any |= disabled(name);
        }
        if (!any) {
            return copy;
        }
        List<String> kept = new ArrayList<>(copy.length);
        for (String name : copy) {
            if (!disabled(name)) {
                kept.add(name);
            }
        }
        return kept.toArray(new String[0]);
    }

    /** Re-reads the property; for tests, which cannot set it before the provider is loaded. */
    static void reload() {
        parsed = parse(read(PROPERTY));
    }

    /**
     * Applies the property and the {@link AlgorithmConstraints} the application set through
     * {@code SSLParameters} to a chain that a plain {@code X509TrustManager} has accepted, as
     * SunJSSE does when it wraps such a manager.
     */
    static void checkChain(X509Certificate[] chain, AlgorithmConstraints constraints)
            throws CertificateException {
        Parsed current = parsed;
        for (X509Certificate certificate : chain) {
            // The property names the signature algorithm as a whole, or its pieces: an entry such
            // as MD5withRSA hits the whole name, an entry such as MD5 the hash piece.
            String signatureAlgorithm = certificate.getSigAlgName();
            for (String name : signatureNames(signatureAlgorithm)) {
                if (current.disables(name)) {
                    throw new CertificateException("Certificate signature algorithm is restricted by "
                        + PROPERTY + ": " + signatureAlgorithm);
                }
            }
            PublicKey publicKey = certificate.getPublicKey();
            String keyAlgorithm = publicKey.getAlgorithm();
            Integer minimum = current.keySizes.get(keyAlgorithm.toUpperCase(Locale.ROOT));
            int size = keySize(publicKey);
            if (minimum != null && size >= 0 && size < minimum) {
                throw new CertificateException("Certificate " + keyAlgorithm + " key of " + size
                    + " bits is restricted by " + PROPERTY);
            }
            if (constraints != null) {
                if (!constraints.permits(SIGNATURE_ONLY, signatureAlgorithm, null)) {
                    throw new CertificateException("Certificate signature algorithm is restricted "
                        + "by the AlgorithmConstraints: " + signatureAlgorithm);
                }
                if (!constraints.permits(ALL_KEY_USAGES, publicKey)) {
                    throw new CertificateException("Certificate key algorithm is restricted by "
                        + "the AlgorithmConstraints: " + keyAlgorithm);
                }
            }
        }
    }

    /**
     * The names an entry of the property could name the signature algorithm by: the whole name,
     * and the hash and the key algorithm it is made of, so {@code SHA256withRSA} is also hit by an
     * entry that names {@code SHA256} or {@code RSA} alone.
     */
    private static List<String> signatureNames(String signatureAlgorithm) {
        List<String> names = new ArrayList<>(3);
        if (signatureAlgorithm == null) {
            return names;
        }
        names.add(signatureAlgorithm);
        int with = signatureAlgorithm.toUpperCase(Locale.ROOT).indexOf("WITH");
        if (with > 0 && with + 4 < signatureAlgorithm.length()) {
            names.add(signatureAlgorithm.substring(0, with));
            names.add(signatureAlgorithm.substring(with + 4));
        }
        return names;
    }

    /**
     * The size of the key in bits, or a negative value if it cannot be told. The key algorithms a
     * certificate carries today offer their size through a plain interface; a newer algorithm
     * exposes a parameter object read through reflection so this provider still runs on older
     * releases.
     */
    private static int keySize(PublicKey key) {
        if (key instanceof RSAPublicKey) {
            return ((RSAPublicKey) key).getModulus().bitLength();
        }
        if (key instanceof ECPublicKey) {
            return ((ECPublicKey) key).getParams().getCurve().getField().getFieldSize();
        }
        if (key instanceof DSAPublicKey) {
            return ((DSAPublicKey) key).getParams().getP().bitLength();
        }
        try {
            Method getParams = key.getClass().getMethod("getParams");
            Object parameters = getParams.invoke(key);
            Method getSize = parameters.getClass().getMethod("getSize");
            return (Integer) getSize.invoke(parameters);
        } catch (ReflectiveOperationException | ClassCastException | NullPointerException e) {
            return -1;
        }
    }
}