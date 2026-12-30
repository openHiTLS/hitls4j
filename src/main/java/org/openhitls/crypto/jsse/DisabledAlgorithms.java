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

import java.io.IOException;
import java.lang.reflect.Method;
import java.security.AlgorithmConstraints;
import java.security.AlgorithmParameters;
import java.security.CryptoPrimitive;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAParams;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import javax.net.ssl.SSLHandshakeException;

import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.util.ECCurveRegistry;

/**
 * What the security property {@code jdk.tls.disabledAlgorithms} rules out. A deployment that
 * hardens its JDK through that property expects every JSSE provider to obey it, so what it lists
 * takes precedence over what this provider enables by default or what the application asks for.
 *
 * <p>An entry can name:</p>
 * <ul>
 * <li>a plain name — a protocol, a cipher suite or a named group it names exactly, and a part
 * of a cipher suite it names: {@code DHE}, {@code SHA1} or {@code AES_128_CBC} rule out every
 * suite built from them;</li>
 * <li>a {@code *} pattern — a suite name with {@code *} in any position, as in
 * {@code TLS_RSA_*} or {@code TLS_*_CBC_*}. A pattern that does not start with {@code TLS_}
 * is rejected with an {@link IllegalArgumentException}, exactly as SunJSSE rejects it, rather
 * than being accepted and matching nothing;</li>
 * <li>an {@code include jdk.disabled.namedCurves} entry, expanded once.</li>
 * </ul>
 *
 * <p>Signature restrictions can target handshake or certificate signatures by scheme name,
 * key algorithm or JCA signature name. Plain names apply to both operations.</p>
 *
 * <p>Key conditions within an entry are conjoined. Separate entries apply
 * independently. A {@code denyAfter} date starts at midnight UTC. Certificate path conditions such
 * as {@code jdkCA} and {@code usage TLSServer} do not restrict TLS keys. Unknown
 * condition keywords fail parsing. Size rules cover named groups, including the classical
 * part of a hybrid. The native stack governs peer-supplied TLS 1.2 DH parameters.</p>
 *
 * <p>For a plain {@code X509TrustManager}, the provider checks signatures, key algorithms,
 * sizes and named curves, skipping a final certificate listed among the accepted issuers.
 * It also checks the chain against the {@link AlgorithmConstraints} the application
 * set through {@code SSLParameters}, with the {@code CryptoPrimitive}s the certificate's key
 * usage extension declares. The application constraints also apply to local chains and
 * chains accepted by an {@code X509ExtendedTrustManager}. The scope here is this property: the
 * {@code jdk.certpath.disabledAlgorithms} property is the certificate path validator's domain
 * and is not read. The property is parsed when this class is initialised, and a value the
 * parser rejects — a wildcard outside a cipher suite name, an unknown comparison operator, a
 * non-numeric bound — fails the initialisation, as SunJSSE's own static field fails for the
 * same entry, so a malformed property is found before the provider is used.</p>
 */
final class DisabledAlgorithms {
    private static final String PROPERTY = "jdk.tls.disabledAlgorithms";
    private static final String NAMED_CURVES = "jdk.disabled.namedCurves";
    private static final String SM3_WITH_SM2_OID = "1.2.156.10197.1.501";

    private static final Set<CryptoPrimitive> SIGNATURE_ONLY =
        Collections.singleton(CryptoPrimitive.SIGNATURE);

    /**
     * The primitives a certificate key is checked against when the key usage extension is
     * absent: all of them, as SunJSSE assumes every bit set then. A constraint has to permit
     * the key for every one, so a constraint that allows signatures but not key agreement
     * still rejects it.
     */
    private static final Set<CryptoPrimitive> ALL_KEY_USAGES = Collections.unmodifiableSet(
        java.util.EnumSet.of(CryptoPrimitive.SIGNATURE, CryptoPrimitive.KEY_ENCAPSULATION,
            CryptoPrimitive.PUBLIC_KEY_ENCRYPTION, CryptoPrimitive.KEY_AGREEMENT));

    /**
     * The parsed property. It is parsed here, when this class is initialised, the way SunJSSE
     * parses the property into the static field of its own {@code SSLAlgorithmConstraints}; a
     * value the parser rejects — a wildcard outside a cipher suite name, an unknown comparison
     * operator, a non-numeric bound — then fails the initialisation with an
     * {@link ExceptionInInitializerError} whose cause is the {@link IllegalArgumentException},
     * and the class stays unusable until the process restarts, so the malformed property has to
     * be corrected before the provider is used. That is what SunJSSE does with the same value
     * (measured on JDK 17 and 21: its context creation fails with an
     * {@code ExceptionInInitializerError} caused by {@code IllegalArgumentException: Wildcard
     * pattern must start with "TLS_"}, and its later uses with {@code NoClassDefFoundError}),
     * so an administrator who typos a wildcard learns of it on the first use, the same way
     * against either provider.
     */
    private static volatile Parsed parsed = parse(read(PROPERTY));

    /** The parsed property, shared by all connections. */
    static final class Parsed {
        final Set<String> names;
        final List<Pattern> patterns;
        final List<String> ignored;
        private final Set<String> handshakeSignatures;
        private final Set<String> certificateSignatures;
        private final Map<String, List<CertificateRule>> rules;
        private final List<ECParameterSpec> curves;
        private final boolean datedSigningCurves;
        private volatile HiTlsSignatureScheme.Selection defaultSignatures;

        Parsed(Builder builder) {
            names = builder.names;
            patterns = builder.patterns;
            ignored = builder.ignored;
            handshakeSignatures = builder.handshakeSignatures;
            certificateSignatures = builder.certificateSignatures;
            rules = builder.rules;
            curves = builder.curves;
            datedSigningCurves = rules.getOrDefault("EC", Collections.emptyList()).stream()
                .anyMatch(rule -> rule.denyAfter != Long.MIN_VALUE);
        }

        boolean permitsCurve(ECParameterSpec key) {
            for (ECParameterSpec curve : curves) {
                if (curve.getCurve().equals(key.getCurve()) && curve.getGenerator().equals(key.getGenerator())
                        && curve.getOrder().equals(key.getOrder()) && curve.getCofactor() == key.getCofactor()) {
                    return false;
                }
            }
            return true;
        }

        /** Returns whether a plain entry or a pattern rules the name out. */
        boolean disables(String name) {
            if (name == null) {
                return false;
            }
            String upper = policyName(name);
            if (names.contains(upper)) {
                return true;
            }
            for (Pattern pattern : patterns) {
                if (pattern.matcher(upper).matches()) {
                    return true;
                }
            }
            return false;
        }

        /** Applies certificate rules that do not require a key size. */
        boolean disablesCertificate(String name) {
            return name != null && (disables(name) || !permitsKey(name, -1));
        }

        HiTlsSignatureScheme.Selection signatureSchemes(AlgorithmConstraints constraints) throws SSLHandshakeException {
            // A cached selection must not outlive a denyAfter boundary.
            if (constraints != null || datedSigningCurves) {
                return HiTlsSignatureScheme.select(this, constraints);
            }
            HiTlsSignatureScheme.Selection selection = defaultSignatures;
            if (selection == null) {
                selection = HiTlsSignatureScheme.select(this, null);
                defaultSignatures = selection;
            }
            return selection;
        }

        boolean disablesSignature(String scheme, String key, String algorithm, boolean handshake) {
            Set<String> scoped = handshake ? handshakeSignatures : certificateSignatures;
            return scoped.contains(policyName(scheme)) || scoped.contains(key.toUpperCase(Locale.ROOT))
                || scoped.contains(algorithm.toUpperCase(Locale.ROOT));
        }

        boolean permitsSigningCurve(String curve) {
            if (disables(curve) || disables("EC")) {
                return false;
            }
            String name = curveName(curve);
            return ECCurveRegistry.getOid(name) == null
                || permitsKey("EC", ECCurveRegistry.getNamedCurve(name).getOrder().bitLength());
        }

        /**
         * Returns whether an entry rules the cipher suite out: by its full name, by a pattern,
         * or by naming one of the parts it is built from — a key exchange, an encryption or
         * a MAC piece, as SunJSSE decomposes them.
         */
        boolean disablesSuite(String suiteName) {
            if (disables(suiteName)) {
                return true;
            }
            if (suiteName == null) {
                return false;
            }
            for (String component : suiteComponents(suiteName)) {
                if (names.contains(component.toUpperCase(Locale.ROOT))) {
                    return true;
                }
            }
            return false;
        }

        boolean permitsKey(String algorithm, int bits) {
            List<CertificateRule> entries = rules.get(policyName(algorithm));
            if (entries != null) {
                for (CertificateRule entry : entries) {
                    if (entry.matches(bits)) {
                        return false;
                    }
                }
            }
            return true;
        }
    }

    private static final class CertificateRule {
        final List<KeySize> sizes = new ArrayList<>();
        long denyAfter = Long.MIN_VALUE;

        boolean matches(int bits) {
            return (denyAfter == Long.MIN_VALUE || System.currentTimeMillis() >= denyAfter) && matchesSize(bits);
        }

        private boolean matchesSize(int bits) {
            for (KeySize size : sizes) {
                if (bits < 0 || !size.matches(bits)) {
                    return false;
                }
            }
            return true;
        }
    }

    private static final class KeySize {
        final String operator;
        final int limit;

        KeySize(String operator, int limit) {
            this.operator = operator;
            this.limit = limit;
        }

        boolean matches(int bits) {
            switch (operator) {
                case "<":
                    return bits < limit;
                case "<=":
                    return bits <= limit;
                case ">":
                    return bits > limit;
                case ">=":
                    return bits >= limit;
                case "==":
                    return bits == limit;
                case "!=":
                    return bits != limit;
                default:
                    throw new AssertionError(operator);
            }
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

    private static String policyName(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        switch (upper) {
            case "RSA_SHA224":
                return "RSA_PKCS1_SHA224";
            case "CURVESM2":
                return "SM2P256V1";
            case "DIFFIEHELLMAN":
                return "DH";
            default:
                return upper;
        }
    }

    // SunEC on Java 8 and 11 looks up these names case-sensitively.
    private static String curveName(String name) {
        if ("curveSM2".equalsIgnoreCase(name)) {
            return "sm2p256v1";
        }
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.startsWith("secp") || lower.startsWith("sect")) {
            return lower;
        }
        if (lower.startsWith("brainpoolp")) {
            return "brainpoolP" + lower.substring("brainpoolP".length());
        }
        if (lower.startsWith("x9.62 ")) {
            return "X" + lower.substring(1);
        }
        return lower.startsWith("nist ") ? name.toUpperCase(Locale.ROOT) : name;
    }

    private static ECParameterSpec curveParameters(String name) {
        name = curveName(name);
        if (ECCurveRegistry.getOid(name) != null) {
            return ECCurveRegistry.getNamedCurve(name);
        }
        CurveParameters curve = lookupCurve(name);
        return curve == null ? null : curve.spec;
    }

    static AlgorithmParameters ecParameters(String name) {
        name = curveName(name);
        CurveParameters curve = lookupCurve(name);
        if (curve == null && ECCurveRegistry.getOid(name) != null) {
            // SSLContext.getInstance(protocol, provider) does not require global registration.
            curve = lookupCurve(name, LocalProvider.INSTANCE);
        }
        return curve == null ? null : curve.parameters;
    }

    private static final class LocalProvider {
        static final Provider INSTANCE = new HiTls4jProvider();
    }

    private static final class CurveParameters {
        final AlgorithmParameters parameters;
        final ECParameterSpec spec;

        CurveParameters(String name, Provider provider) throws GeneralSecurityException {
            parameters = AlgorithmParameters.getInstance("EC", provider);
            parameters.init(new ECGenParameterSpec(name));
            spec = parameters.getParameterSpec(ECParameterSpec.class);
        }
    }

    private static CurveParameters lookupCurve(String name) {
        // A provider ahead of the JDK's may support only a subset of its curves.
        for (Provider provider : Security.getProviders()) {
            CurveParameters curve = lookupCurve(name, provider);
            if (curve != null) {
                return curve;
            }
        }
        return null;
    }

    private static CurveParameters lookupCurve(String name, Provider provider) {
        try {
            return provider.getService("AlgorithmParameters", "EC") == null
                ? null : new CurveParameters(name, provider);
        } catch (GeneralSecurityException | RuntimeException | LinkageError e) {
            // Another provider may recognize this name.
            return null;
        }
    }

    static Parsed parse(String value) {
        return parse(value, read(NAMED_CURVES));
    }

    private static String[] entries(String value) {
        if (value == null) {
            return new String[0];
        }
        value = value.trim();
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            value = value.substring(1, value.length() - 1);
        }
        return value.split(",");
    }

    static Parsed parse(String value, String namedCurves) {
        Builder builder = new Builder();
        for (String part : entries(value)) {
            String entry = part.trim();
            if (("include " + NAMED_CURVES).equalsIgnoreCase(entry)) {
                includeNamedCurves(namedCurves, builder);
            } else if (!entry.isEmpty()) {
                parseEntry(entry, builder);
            }
        }
        return builder.build();
    }

    private static void includeNamedCurves(String value, Builder builder) {
        for (String part : entries(value)) {
            String name = part.trim();
            if ("include".equalsIgnoreCase(name.split("\\s+", 2)[0])) {
                throw new IllegalArgumentException("Nested include in " + NAMED_CURVES);
            }
            // Names may contain spaces even when no installed provider knows the curve.
            builder.name(name);
        }
    }

    private static void parseEntry(String entry, Builder builder) {
        String[] parts = entry.split("\\s+", 2);
        // Some named curves contain whitespace, e.g. X9.62 prime192v2.
        if (parts.length == 1 || curveParameters(entry) != null) {
            builder.name(entry);
            return;
        }
        String algorithm = policyName(parts[0]);
        String[] conditions = parts[1].split("&", -1);
        CertificateRule rule = new CertificateRule();
        boolean checkKey = true;
        boolean scoped = false;
        boolean jdkCA = false;
        for (int i = 0; i < conditions.length; i++) {
            String condition = conditions[i].trim();
            String[] tokens = condition.split("\\s+");
            if ("keySize".equalsIgnoreCase(tokens[0]) && tokens.length == 3) {
                String operator = tokens[1];
                if (!"<".equals(operator) && !"<=".equals(operator) && !">".equals(operator)
                        && !">=".equals(operator) && !"==".equals(operator) && !"!=".equals(operator)) {
                    throw new IllegalArgumentException("Unknown operator in '" + entry
                        + "' of " + PROPERTY + ": " + operator);
                }
                rule.sizes.add(new KeySize(operator, parseLimit(entry, tokens[2])));
            } else if ("denyAfter".equalsIgnoreCase(tokens[0])) {
                if (tokens.length != 2 || rule.denyAfter != Long.MIN_VALUE) {
                    throw new IllegalArgumentException("Invalid denyAfter condition in " + entry);
                }
                try {
                    LocalDate date = LocalDate.parse(tokens[1]);
                    rule.denyAfter = date.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli();
                } catch (DateTimeParseException | ArithmeticException e) {
                    throw new IllegalArgumentException("Invalid denyAfter date in " + entry, e);
                }
            } else if ("usage".equalsIgnoreCase(tokens[0]) && tokens.length > 1) {
                // SunJSSE checks only the head of a condition chain for TLS signature scopes.
                scoped |= builder.signatureUsage(algorithm, tokens, i == 0);
                checkKey = false;
            } else if ("jdkCA".equalsIgnoreCase(condition) && !jdkCA) {
                checkKey = false;
                jdkCA = true;
            } else {
                throw new IllegalArgumentException("Constraint unknown: " + condition + " in " + PROPERTY);
            }
        }
        if (checkKey) {
            builder.rules.computeIfAbsent(algorithm, k -> new ArrayList<>()).add(rule);
        } else if (!scoped) {
            builder.ignored.add(entry);
        }
    }

    private static int parseLimit(String entry, String token) {
        try {
            return Integer.parseInt(token);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                "Not a number in '" + entry + "' of " + PROPERTY + ": " + token);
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

    /**
     * Returns a copy of {@code names} without the cipher suites the property rules out, in
     * order: by name, by pattern, or by a part of the suite an entry names.
     */
    static String[] withoutDisabledSuites(String[] names) {
        String[] copy = names.clone();
        boolean any = false;
        for (String name : copy) {
            any |= parsed.disablesSuite(name);
        }
        if (!any) {
            return copy;
        }
        List<String> kept = new ArrayList<>(copy.length);
        for (String name : copy) {
            if (!parsed.disablesSuite(name)) {
                kept.add(name);
            }
        }
        return kept.toArray(new String[0]);
    }

    /** Replaces the parsed property; for tests, which cannot set it before the class is loaded. */
    static void parsedForTest(Parsed replacement) {
        parsed = replacement;
    }

    /** The current snapshot of the security property. */
    static Parsed currentParsed() {
        return parsed;
    }

    /**
     * Applies the property and the {@link AlgorithmConstraints} the application set through
     * {@code SSLParameters} to a chain that a plain {@code X509TrustManager} has accepted, as
     * SunJSSE does when it wraps such a manager. The chain end is left out when the trust
     * manager vouches for it itself, and each certificate is checked with the
     * {@code CryptoPrimitive}s its key usage extension declares.
     *
     * @param acceptedIssuers the anchors of the trust manager, null or empty for none
     */
    static void checkChain(X509Certificate[] chain, X509Certificate[] acceptedIssuers,
            AlgorithmConstraints constraints) throws CertificateException {
        Parsed current = parsed;
        for (int i = lastUntrusted(chain, acceptedIssuers); i >= 0; i--) {
            X509Certificate certificate = chain[i];
            // The property names the signature algorithm as a whole, or its pieces: an entry
            // such as MD5withRSA hits the whole name, entries such as MD5, SHA-1 or RSA hit a
            // piece.
            String signatureAlgorithm = signatureName(certificate);
            for (String name : signatureNames(signatureAlgorithm)) {
                if (current.disablesCertificate(name)) {
                    throw new CertificateException("Certificate signature algorithm is restricted by "
                        + PROPERTY + ": " + signatureAlgorithm);
                }
            }
            // The property names the key algorithm too: an entry such as EC rejects the keys
            // of that algorithm, whatever signs the certificate.
            PublicKey publicKey = certificate.getPublicKey();
            String keyAlgorithm = publicKey.getAlgorithm();
            if (current.disablesCertificate(keyAlgorithm)) {
                throw new CertificateException("Certificate key algorithm is restricted by "
                    + PROPERTY + ": " + keyAlgorithm);
            }
            if (publicKey instanceof ECPublicKey && !current.permitsCurve(((ECPublicKey) publicKey).getParams())) {
                throw new CertificateException("Certificate curve is restricted by " + PROPERTY);
            }
            int size = keySize(publicKey);
            if (size >= 0 && !current.permitsKey(keyAlgorithm, size)) {
                throw new CertificateException("Certificate " + keyAlgorithm + " key of " + size
                    + " bits is restricted by " + PROPERTY);
            }
        }
        checkConstraints(chain, acceptedIssuers, constraints);
    }

    static int lastUntrusted(X509Certificate[] chain, X509Certificate[] anchors) {
        int last = chain.length - 1;
        return last >= 0 && anchors != null && Arrays.asList(anchors).contains(chain[last]) ? last - 1 : last;
    }

    /** An explicit rejection by the application allows a client to try another identity. */
    static final class ConstraintViolation extends CertificateException {
        private static final long serialVersionUID = 1L;

        ConstraintViolation(String message) {
            super(message);
        }
    }

    static void checkConstraints(X509Certificate[] chain, X509Certificate[] anchors,
            AlgorithmConstraints constraints) throws CertificateException {
        if (constraints == null || chain == null) {
            return;
        }
        for (int i = lastUntrusted(chain, anchors); i >= 0; i--) {
            X509Certificate cert = chain[i];
            String signature = signatureName(cert);
            AlgorithmParameters parameters = signatureParameters(cert);
            PublicKey issuer = i + 1 < chain.length ? chain[i + 1].getPublicKey() : issuerKey(cert, anchors);
            if (!constraints.permits(SIGNATURE_ONLY, signature, parameters)
                    || (issuer != null && !constraints.permits(SIGNATURE_ONLY, signature, issuer, parameters))) {
                throw new ConstraintViolation("Certificate signature restricted by AlgorithmConstraints: "
                    + signature);
            }
            PublicKey key = cert.getPublicKey();
            if (!constraints.permits(keyPrimitives(cert), key)) {
                throw new ConstraintViolation("Certificate key restricted by AlgorithmConstraints: "
                    + key.getAlgorithm());
            }
        }
    }

    private static PublicKey issuerKey(X509Certificate cert, X509Certificate[] anchors) {
        if (anchors != null) {
            for (X509Certificate anchor : anchors) {
                if (cert.getIssuerX500Principal().equals(anchor.getSubjectX500Principal())) {
                    try {
                        cert.verify(anchor.getPublicKey());
                        return anchor.getPublicKey();
                    } catch (GeneralSecurityException e) {
                        // Different issuers may share a subject name.
                    }
                }
            }
        }
        return null;
    }

    private static AlgorithmParameters signatureParameters(X509Certificate cert) throws CertificateException {
        byte[] encoded = cert.getSigAlgParams();
        if (encoded == null || (encoded.length == 2 && encoded[0] == 5 && encoded[1] == 0)) {
            return null;
        }
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance(cert.getSigAlgName());
            parameters.init(encoded);
            return parameters;
        } catch (GeneralSecurityException | IOException e) {
            throw new CertificateException("Cannot decode parameters of " + cert.getSigAlgName(), e);
        }
    }

    /** Returns the JCA name of the algorithm a certificate is signed with. */
    static String signatureName(X509Certificate certificate) {
        // JDK 8 has no name for this one and reports the object identifier, JDK 11 spells it SM3WITHSM2.
        return SM3_WITH_SM2_OID.equals(certificate.getSigAlgOID()) ? "SM3withSM2" : certificate.getSigAlgName();
    }

    /**
     * The names an entry of the property could name the signature algorithm by: the whole
     * name, the hash and the key algorithm it is made of — {@code SHA256withRSA} is also hit
     * by an entry that names {@code SHA256}, {@code SHA-256} or {@code RSA} alone — with both
     * spellings of a hash, as SunJSSE reads both.
     */
    static List<String> signatureNames(String signatureAlgorithm) {
        List<String> names = new ArrayList<>(6);
        if (signatureAlgorithm == null) {
            return names;
        }
        names.add(signatureAlgorithm);
        int with = signatureAlgorithm.toUpperCase(Locale.ROOT).indexOf("WITH");
        if (with > 0 && with + 4 < signatureAlgorithm.length()) {
            addWithAlias(names, signatureAlgorithm.substring(0, with));
            addWithAlias(names, signatureAlgorithm.substring(with + 4));
        }
        return names;
    }

    /** Adds a piece of a signature name, with the other spelling of a hash as well. */
    private static void addWithAlias(List<String> names, String piece) {
        names.add(piece);
        String upper = piece.toUpperCase(Locale.ROOT);
        if (upper.startsWith("SHA-")) {
            names.add("SHA" + upper.substring(4));
        } else if (upper.startsWith("SHA") && upper.length() > 3 && upper.charAt(3) != '-') {
            names.add("SHA-" + upper.substring(3));
        }
    }

    /**
     * The primitives a certificate's key is used for, from its key usage extension — the
     * bits SunJSSE maps to a primitive, and all of them when the extension is absent.
     */
    private static Set<CryptoPrimitive> keyPrimitives(X509Certificate certificate)
            throws CertificateException {
        boolean[] keyUsage = certificate.getKeyUsage();
        if (keyUsage == null) {
            return ALL_KEY_USAGES;
        }
        Set<CryptoPrimitive> primitives = EnumSet.noneOf(CryptoPrimitive.class);
        if (keyUsage.length > 0 && keyUsage[0] || keyUsage.length > 1 && keyUsage[1]
                || keyUsage.length > 5 && keyUsage[5] || keyUsage.length > 6 && keyUsage[6]) {
            // digitalSignature, nonRepudiation, keyCertSign, cRLSign
            primitives.add(CryptoPrimitive.SIGNATURE);
        }
        if (keyUsage.length > 2 && keyUsage[2]) {
            // keyEncipherment
            primitives.add(CryptoPrimitive.KEY_ENCAPSULATION);
        }
        if (keyUsage.length > 3 && keyUsage[3]) {
            // dataEncipherment
            primitives.add(CryptoPrimitive.PUBLIC_KEY_ENCRYPTION);
        }
        if (keyUsage.length > 4 && keyUsage[4]) {
            // keyAgreement
            primitives.add(CryptoPrimitive.KEY_AGREEMENT);
        }
        if (primitives.isEmpty()) {
            throw new CertificateException("Incorrect key usage extension bits of the certificate");
        }
        return primitives;
    }

    /**
     * The parts a cipher suite is built from, the way SunJSSE decomposes one: the key
     * exchange, the encryption, the MAC and the PRF hash. An entry that names any of them
     * rules the suite out.
     */
    private static List<String> suiteComponents(String suiteName) {
        if (suiteName == null || !suiteName.startsWith("TLS_")) {
            return Collections.emptyList();
        }
        String rest = suiteName.substring("TLS_".length());
        List<String> components = new ArrayList<>();
        int sm4 = rest.indexOf("_SM4_");
        if (sm4 > 0 && rest.endsWith("_SM3")) {
            // TLCP: key exchange, cipher and hash, authenticated with SM2 in every suite.
            String cipher = rest.substring(sm4 + 1, rest.length() - "_SM3".length());
            addComponents(components, KEY_EXCHANGES, rest.substring(0, sm4));
            components.addAll(Arrays.asList("SM4", cipher.substring("SM4_".length()), "NoPadding", cipher));
            addComponents(components, HASHES, "SM3");
            return components;
        }
        int with = rest.indexOf("_WITH_");
        if (with >= 0) {
            addComponents(components, KEY_EXCHANGES, rest.substring(0, with));
            rest = rest.substring(with + "_WITH_".length());
        }
        if (rest.startsWith("AES_")) {
            int hash = rest.indexOf("_SHA");
            String cipher = hash < 0 ? rest : rest.substring(0, hash);
            components.add("AES");
            components.add(cipher.substring(cipher.lastIndexOf('_') + 1));
            components.add("NoPadding");
            if (with >= 0) {
                components.add(cipher);
            }
        } else if (rest.startsWith("CHACHA20_POLY1305_")) {
            components.add("ChaCha20-Poly1305");
        } else {
            return components;
        }
        // CBC_SHA uses SHA-1 for records and SHA-256 for the TLS 1.2 PRF.
        if (rest.endsWith("_CBC_SHA")) {
            addComponents(components, HASHES, "SHA");
        }
        addComponents(components, HASHES, rest.endsWith("_SHA384") ? "SHA384" : "SHA256");
        return components;
    }

    private static void addComponents(List<String> components, String[][] table, String name) {
        for (String[] row : table) {
            if (row[0].equals(name)) {
                addAll(components, row);
                return;
            }
        }
    }

    private static void addAll(List<String> components, String[] row) {
        for (int i = 1; i < row.length; i++) {
            components.add(row[i]);
        }
    }

    /** What a key exchange piece of a suite name contributes, as SunJSSE decomposes it. */
    private static final String[][] KEY_EXCHANGES = {
        {"RSA", "RSA"},
        {"DHE_RSA", "RSA", "DH", "DHE", "DiffieHellman", "DHE_RSA"},
        {"DHE_DSS", "DSA", "DSS", "DH", "DHE", "DiffieHellman", "DHE_DSS"},
        {"DH_RSA", "RSA", "DH", "DiffieHellman", "DH_RSA"},
        {"DH_DSS", "DSA", "DSS", "DH", "DiffieHellman", "DH_DSS"},
        {"DH_anon", "ANON", "DH", "DiffieHellman", "DH_ANON"},
        {"ECDHE_RSA", "ECDHE", "RSA", "ECDHE_RSA"},
        {"ECDHE_ECDSA", "ECDHE", "ECDSA", "ECDHE_ECDSA"},
        {"ECDH_RSA", "ECDH", "RSA", "ECDH_RSA"},
        {"ECDH_ECDSA", "ECDH", "ECDSA", "ECDH_ECDSA"},
        {"ECDH_anon", "ANON", "ECDH", "ECDH_ANON"},
        // TLCP
        {"ECC", "ECC", "SM2"},
        {"ECDHE", "ECDHE", "SM2"},
    };

    /** Names for the record MAC and PRF hashes. */
    private static final String[][] HASHES = {
        {"SHA384", "SHA384", "SHA-384", "HmacSHA384"},
        {"SHA256", "SHA256", "SHA-256", "HmacSHA256"},
        {"SHA", "SHA1", "SHA-1", "HmacSHA1"},
        {"SM3", "SM3", "HmacSM3"},
    };

    /** Builds one {@link Parsed} while the entries are read. */
    private static final class Builder {
        private final Set<String> names = new HashSet<>();
        private final List<ECParameterSpec> curves = new ArrayList<>();
        private final Set<String> handshakeSignatures = new HashSet<>();
        private final Set<String> certificateSignatures = new HashSet<>();
        private final Map<String, List<CertificateRule>> rules = new HashMap<>();
        private final List<Pattern> patterns = new ArrayList<>();
        private final List<String> ignored = new ArrayList<>();

        boolean signatureUsage(String name, String[] tokens, boolean first) {
            boolean handshake = false;
            boolean certificate = false;
            boolean other = false;
            for (int i = 1; i < tokens.length; i++) {
                if ("HandshakeSignature".equalsIgnoreCase(tokens[i])) {
                    handshake = true;
                } else if ("CertificateSignature".equalsIgnoreCase(tokens[i])) {
                    certificate = true;
                } else {
                    other = true;
                }
            }
            if (other && (handshake || certificate)) {
                throw new IllegalArgumentException("Can't mix TLS signature scopes with other usages in " + PROPERTY);
            }
            if (!first || other) {
                return false;
            }
            if (handshake) {
                handshakeSignatures.add(name);
            }
            if (certificate) {
                certificateSignatures.add(name);
            }
            return true;
        }

        void name(String algorithm) {
            if (algorithm.isEmpty()) {
                return;
            }
            String upper = policyName(algorithm);
            if (upper.indexOf('*') >= 0) {
                if (!upper.startsWith("TLS_")) {
                    // A pattern is for cipher suite names only; anything else is a
                    // configuration error, and SunJSSE rejects it the same way.
                    throw new IllegalArgumentException("Wildcard pattern of " + PROPERTY
                        + " must start with \"TLS_\": " + algorithm);
                }
                patterns.add(Pattern.compile("^\\Q" + upper.replace("*", "\\E.*\\Q") + "\\E$"));
                return;
            }
            names.add(upper);
            ECParameterSpec curve = curveParameters(algorithm);
            if (curve != null) {
                curves.add(curve);
            }
        }

        Parsed build() {
            return new Parsed(this);
        }
    }

    /**
     * The size of a key in bits, or a negative value if it cannot be told. The key algorithms a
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
            DSAParams params = ((DSAPublicKey) key).getParams();
            return params == null ? -1 : params.getP().bitLength();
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
