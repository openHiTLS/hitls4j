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

import java.nio.charset.StandardCharsets;
import java.security.AlgorithmConstraints;
import java.security.CryptoPrimitive;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.openhitls.crypto.core.TlsNative;

/**
 * The key exchange groups exposed through JSSE. A group is offered if the loaded openHiTLS build
 * provides it. Names are the ones of the IANA registry, as in the JDK, and are matched without
 * regard to case.
 */
final class HiTlsNamedGroup {
    /**
     * The system property of the JDK that replaces the default groups: names separated by commas,
     * the most preferred first. It is read whenever an engine, socket or server socket is created.
     */
    static final String PROPERTY = "jdk.tls.namedGroups";

    /** A post-quantum KEM combined with an elliptic curve. */
    private static final int HYBRID = 0;
    private static final int ELLIPTIC = 1;
    private static final int FINITE_FIELD = 2;

    private static final int TLS13 = 1;
    private static final int TLS12 = 1 << 1;
    private static final int DTLS13 = 1 << 2;
    private static final int DTLS12 = 1 << 3;
    private static final int ONLY_13 = TLS13 | DTLS13;
    private static final int ONLY_12 = TLS12 | DTLS12;
    private static final int ALL = ONLY_13 | ONLY_12;

    /**
     * The curve of TLCP and DTLCP. There is no group negotiation in these protocols: it is the
     * curve of the certificates and of the key exchange. {@value #PROPERTY} is about the choice a
     * (D)TLS handshake makes and does not apply.
     */
    private static final HiTlsNamedGroup TLCP = new HiTlsNamedGroup("curveSM2", ELLIPTIC, 256, 0, true);

    private static final List<HiTlsNamedGroup> SUPPORTED;
    private static final Map<String, HiTlsNamedGroup> BY_NAME;
    private static final Set<CryptoPrimitive> AGREEMENT = Collections.singleton(CryptoPrimitive.KEY_AGREEMENT);
    private static final Set<CryptoPrimitive> ENCAPSULATION = Collections.singleton(CryptoPrimitive.KEY_ENCAPSULATION);

    /** Standard name. */
    final String name;
    /** Name in the group lists of openHiTLS. */
    private final String nativeName;
    private final int kind;
    private final String curve;
    private final String kem;
    private final int bits;
    /** The protocol versions openHiTLS uses the group with. */
    private final int versions;
    private final boolean enabledByDefault;

    static {
        // The defaults come first, in the order of the default list of openHiTLS.
        HiTlsNamedGroup[] table = {
            new HiTlsNamedGroup("X25519MLKEM768", HYBRID, 255, ONLY_13, true),
            new HiTlsNamedGroup("x25519", ELLIPTIC, 255, ALL, true),
            new HiTlsNamedGroup("secp256r1", ELLIPTIC, 256, ALL, true),
            new HiTlsNamedGroup("secp384r1", ELLIPTIC, 384, ALL, true),
            new HiTlsNamedGroup("secp521r1", ELLIPTIC, 521, ALL, true),
            new HiTlsNamedGroup("curveSM2", ELLIPTIC, 256, TLS13, true),
            new HiTlsNamedGroup("ffdhe2048", FINITE_FIELD, 2048, ONLY_13, true),
            new HiTlsNamedGroup("ffdhe3072", FINITE_FIELD, 3072, ONLY_13, true),
            new HiTlsNamedGroup("ffdhe4096", FINITE_FIELD, 4096, ONLY_13, true),
            new HiTlsNamedGroup("ffdhe6144", FINITE_FIELD, 6144, ONLY_13, true),
            new HiTlsNamedGroup("ffdhe8192", FINITE_FIELD, 8192, ONLY_13, true),
            new HiTlsNamedGroup("SecP256r1MLKEM768", HYBRID, 256, ONLY_13, false),
            new HiTlsNamedGroup("SecP384r1MLKEM1024", HYBRID, 384, ONLY_13, false),
            new HiTlsNamedGroup("brainpoolP256r1", ELLIPTIC, 256, ONLY_12, false),
            new HiTlsNamedGroup("brainpoolP384r1", ELLIPTIC, 384, ONLY_12, false),
            new HiTlsNamedGroup("brainpoolP512r1", ELLIPTIC, 512, ONLY_12, false),
        };
        List<HiTlsNamedGroup> supported = new ArrayList<>();
        Map<String, HiTlsNamedGroup> byName = new HashMap<>();
        for (HiTlsNamedGroup group : table) {
            if (!TlsNative.namedGroupAvailable(group.nativeName.getBytes(StandardCharsets.US_ASCII))) {
                continue;
            }
            supported.add(group);
            byName.put(key(group.name), group);
        }
        SUPPORTED = Collections.unmodifiableList(supported);
        BY_NAME = Collections.unmodifiableMap(byName);
    }

    private HiTlsNamedGroup(String name, int kind, int bits, int versions, boolean enabledByDefault) {
        this.name = name;
        this.nativeName = "curveSM2".equals(name) ? "curveSm2" : name;
        this.kind = kind;
        this.bits = bits;
        if (kind == HYBRID) {
            int split = name.indexOf("MLKEM");
            curve = key(name.substring(0, split));
            kem = "ML-KEM-" + name.substring(split + "MLKEM".length());
        } else {
            curve = kind == ELLIPTIC ? name : null;
            kem = null;
        }
        this.versions = versions;
        this.enabledByDefault = enabledByDefault;
    }

    private static String key(String name) {
        return name.trim().toLowerCase(Locale.ROOT);
    }

    private boolean fits(boolean dtls) {
        return (versions & (dtls ? DTLS13 | DTLS12 : TLS13 | TLS12)) != 0;
    }

    private boolean fits13(boolean dtls) {
        return (versions & (dtls ? DTLS13 : TLS13)) != 0;
    }

    private boolean fits12(boolean dtls) {
        return (versions & (dtls ? DTLS12 : TLS12)) != 0;
    }

    /** Returns the groups supported for TLS or DTLS, the defaults first. */
    static String[] supportedNames(boolean dtls) {
        List<String> names = new ArrayList<>();
        for (HiTlsNamedGroup group : SUPPORTED) {
            if (group.fits(dtls)) {
                names.add(group.name);
            }
        }
        return names.toArray(new String[0]);
    }

    /**
     * Returns the groups a new engine or socket starts with: those of the system property
     * {@value #PROPERTY} if it is set, the built-in defaults otherwise. The result is empty if
     * the property names no group that can be used.
     */
    static String[] defaultNames(boolean dtls) {
        String property;
        try {
            property = System.getProperty(PROPERTY);
        } catch (SecurityException e) {
            property = null;
        }
        if (property != null) {
            property = property.trim();
            if (property.length() > 1 && property.charAt(0) == '"' && property.charAt(property.length() - 1) == '"') {
                property = property.substring(1, property.length() - 1).trim();
            }
            if (!property.isEmpty()) {
                return select(property.split(","), dtls);
            }
        }
        DisabledAlgorithms.Parsed policy = DisabledAlgorithms.currentParsed();
        List<String> names = new ArrayList<>();
        for (HiTlsNamedGroup group : SUPPORTED) {
            if (group.enabledByDefault && group.fits(dtls) && group.permittedBy(policy)) {
                names.add(group.name);
            }
        }
        return names.toArray(new String[0]);
    }

    /**
     * Reduces a list to the groups that can be used, under their standard names and in the given
     * order. Names that are unknown, belong to the other protocol family or come a second time
     * are left out, as JSSE asks of a provider.
     */
    static String[] select(String[] names, boolean dtls) {
        return permitted(names, dtls, null);
    }

    static String[] permitted(String[] names, boolean dtls, AlgorithmConstraints constraints) {
        DisabledAlgorithms.Parsed policy = DisabledAlgorithms.currentParsed();
        List<String> allowed = new ArrayList<>();
        for (HiTlsNamedGroup group : resolve(names, dtls)) {
            if (group.permittedBy(policy) && (constraints == null || group.permittedBy(constraints))) {
                allowed.add(group.name);
            }
        }
        return allowed.toArray(new String[0]);
    }

    /** Returns the names of the groups of TLCP and DTLCP. */
    static String[] tlcpNames() {
        return new String[] {TLCP.name};
    }

    /**
     * Reduces a list to what TLCP can use: the name of its curve, or nothing if the list does not
     * have it or {@code jdk.tls.disabledAlgorithms} or the constraints rule it out.
     */
    static String[] permittedForTlcp(String[] names, AlgorithmConstraints constraints) {
        boolean listed = false;
        for (String name : names) {
            listed |= name != null && key(name).equals(key(TLCP.name));
        }
        return listed && TLCP.permittedBy(DisabledAlgorithms.currentParsed())
            && (constraints == null || TLCP.permittedBy(constraints)) ? tlcpNames() : new String[0];
    }

    private boolean permittedBy(DisabledAlgorithms.Parsed policy) {
        if (policy.disables(name) || (kind == HYBRID
                && (policy.disables(curve) || policy.disables("ML-KEM") || policy.disables(kem)))) {
            return false;
        }
        String family = kind == FINITE_FIELD ? "DiffieHellman" : ("x25519".equals(curve) ? "XDH" : "EC");
        return !policy.disables(family) && policy.permitsKey(family, bits);
    }

    private boolean permittedBy(AlgorithmConstraints constraints) {
        if (kind == FINITE_FIELD) {
            return constraints.permits(AGREEMENT, name, null)
                && constraints.permits(AGREEMENT, "DiffieHellman", null);
        }
        if (kind == HYBRID && (!constraints.permits(AGREEMENT, name, null)
                || !constraints.permits(ENCAPSULATION, "ML-KEM", null)
                || !constraints.permits(ENCAPSULATION, kem, null))) {
            return false;
        }
        return permitsCurve(constraints, curve);
    }

    /** A signing curve need not be in the configured key exchange group list. */
    static boolean permitsCurve(AlgorithmConstraints constraints, String curve) {
        if (!constraints.permits(AGREEMENT, curve, null)) {
            return false;
        }
        if ("x25519".equals(curve)) {
            return constraints.permits(AGREEMENT, "XDH", null);
        }
        return constraints.permits(AGREEMENT, "EC", DisabledAlgorithms.ecParameters(curve));
    }

    private static List<HiTlsNamedGroup> resolve(String[] names, boolean dtls) {
        List<HiTlsNamedGroup> groups = new ArrayList<>();
        if (names != null) {
            for (String name : names) {
                HiTlsNamedGroup group = name == null ? null : BY_NAME.get(key(name));
                if (group != null && group.fits(dtls) && !groups.contains(group)) {
                    groups.add(group);
                }
            }
        }
        return groups;
    }

    /** Returns whether one of the groups can be used with (D)TLS 1.3. */
    static boolean anyFor13(String[] names, boolean dtls) {
        for (HiTlsNamedGroup group : resolve(names, dtls)) {
            if (group.fits13(dtls)) {
                return true;
            }
        }
        return false;
    }

    /** Returns whether one of the groups is a curve for the ECDHE cipher suites of (D)TLS 1.2. */
    static boolean anyFor12(String[] names, boolean dtls) {
        for (HiTlsNamedGroup group : resolve(names, dtls)) {
            if (group.fits12(dtls)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Writes a list in the notation of {@code HITLS_SetGroupList}: {@code :} separates groups,
     * {@code /} closes a tuple, and {@code *} marks a group whose key share goes into the first
     * ClientHello.
     *
     * <p>A server works through the tuples in order and takes the first one that has a group in
     * common with the client, even if that costs a HelloRetryRequest; within a tuple it prefers a
     * group the client sent a key share for. Groups of one kind that follow each other form a
     * tuple, so a hybrid group listed ahead of the classic ones is chosen whenever the client
     * supports it. For the default groups the result is the default list of openHiTLS.
     *
     * <p>A client sends a key share for its first group and, if that is a hybrid one, for its
     * first elliptic curve as well, which saves a round trip with servers that lack the hybrid.
     *
     * @return the list, or {@code null} if it holds no group
     */
    static byte[] encode(String[] names, boolean dtls) {
        List<HiTlsNamedGroup> groups = resolve(names, dtls);
        if (groups.isEmpty()) {
            return null;
        }
        HiTlsNamedGroup first = null;
        HiTlsNamedGroup companion = null;
        for (HiTlsNamedGroup group : groups) {
            if (!group.fits13(dtls)) {
                continue;
            }
            if (first == null) {
                first = group;
                if (group.kind != HYBRID) {
                    break;
                }
            } else if (group.kind == ELLIPTIC) {
                companion = group;
                break;
            }
        }
        StringBuilder list = new StringBuilder();
        HiTlsNamedGroup previous = null;
        for (HiTlsNamedGroup group : groups) {
            if (previous != null) {
                list.append(previous.kind == group.kind ? ':' : '/');
            }
            if (group == first || group == companion) {
                list.append('*');
            }
            list.append(group.nativeName);
            previous = group;
        }
        return list.toString().getBytes(StandardCharsets.US_ASCII);
    }

    @Override
    public String toString() {
        return name;
    }
}
