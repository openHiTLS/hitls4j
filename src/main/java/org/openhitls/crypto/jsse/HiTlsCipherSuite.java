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

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.openhitls.crypto.core.TlsNative;

/**
 * Certificate-based cipher suites known to JSSE and provided by the loaded openHiTLS build.
 */
final class HiTlsCipherSuite {
    /** Name reported by a session before a cipher suite has been negotiated. */
    static final String NULL_SUITE = "SSL_NULL_WITH_NULL_NULL";

    /**
     * Largest CBC padding the stack emits. openHiTLS pads only to the cipher block boundary
     * (rec_crypto_cbc.c, RecConnGetCbcPaddingLen), so for the 16-byte AES and SM4 blocks the padding
     * is at most 15 bytes plus the 1-byte padding_length field. This feeds {@link #maxOverhead},
     * the sending-side capacity check of the engine; counting the receiver-side 255-byte limit of
     * RFC 5246 here makes wrap() demand room no record the stack ever emits needs, which a
     * DTLS application can see as a false BUFFER_OVERFLOW with MTU-sized buffers.
     */
    private static final int MAX_CBC_PADDING = 16;

    /** The suites of TLS and DTLS. */
    private static final Suites TLS;
    /** The suites of TLCP and DTLCP. */
    private static final Suites TLCP;
    private static final Map<String, HiTlsCipherSuite> BY_NAME;
    private static final Map<Integer, HiTlsCipherSuite> BY_ID;

    final int id;
    final String name;
    /** Whether this is a TLS 1.3 / DTLS 1.3 suite. */
    final boolean tls13;
    final boolean enabledByDefault;
    /** Whether the suite needs the encryption certificate of the client: the ECDHE suites of TLCP. */
    final boolean clientPair;
    /** Key exchange name handed to {@code X509TrustManager.checkServerTrusted} as authType. */
    final String authType;
    /** Smallest number of bytes a record adds to its plaintext, not counting the record header. */
    final int minOverhead;
    /** Largest number of bytes a record adds to its plaintext, not counting the record header. */
    final int maxOverhead;

    static {
        // Listed in preference order. The CCM_8 suites are left out: with their 64 bit tag they
        // are below the security level openHiTLS enforces by default.
        Object[][] table = {
            // TLS 1.3
            {0x1302, "TLS_AES_256_GCM_SHA384", true},
            {0x1301, "TLS_AES_128_GCM_SHA256", true},
            {0x1303, "TLS_CHACHA20_POLY1305_SHA256", true},
            {0x1304, "TLS_AES_128_CCM_SHA256", false},
            // TLS 1.2, forward secret AEAD
            {0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", true},
            {0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", true},
            {0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", true},
            {0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", true},
            {0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", true},
            {0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", true},
            {0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", false},
            {0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", false},
            {0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", false},
            {0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", false},
            {0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", false},
            {0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM", false},
            {0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM", false},
            // TLS 1.2, forward secret CBC
            {0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", false},
            {0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", false},
            {0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", false},
            {0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", false},
            {0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", false},
            {0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", false},
            {0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", false},
            {0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", false},
            {0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", false},
            {0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", false},
            {0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", false},
            {0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", false},
            // TLS 1.2, RSA key transport
            {0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", false},
            {0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", false},
            {0xC09D, "TLS_RSA_WITH_AES_256_CCM", false},
            {0xC09C, "TLS_RSA_WITH_AES_128_CCM", false},
            {0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", false},
            {0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", false},
            {0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", false},
            {0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", false},
        };
        // CBC is on by default here: peers that implement GM/T 0024-2014, the predecessor of TLCP,
        // know no other mode. The ECDHE suites agree on a key with the encryption certificates of
        // both sides, so they fail with every client that has none. An application has to ask for them.
        Object[][] tlcpTable = {
            {0xE053, "TLS_ECC_SM4_GCM_SM3", true},
            {0xE013, "TLS_ECC_SM4_CBC_SM3", true},
            {0xE051, "TLS_ECDHE_SM4_GCM_SM3", false},
            {0xE011, "TLS_ECDHE_SM4_CBC_SM3", false},
        };
        Map<String, HiTlsCipherSuite> byName = new HashMap<>();
        Map<Integer, HiTlsCipherSuite> byId = new HashMap<>();
        TLS = load(table, false, byName, byId);
        TLCP = load(tlcpTable, true, byName, byId);
        BY_NAME = Collections.unmodifiableMap(byName);
        BY_ID = Collections.unmodifiableMap(byId);
    }

    /** What the loaded openHiTLS build provides of a table of suites. */
    private static final class Suites {
        final List<HiTlsCipherSuite> supported;
        final Set<String> knownNames;
        final String[] supportedNames;
        final String[] defaultNames;

        Suites(List<HiTlsCipherSuite> supported, Set<String> knownNames, List<String> names, List<String> defaults) {
            this.supported = Collections.unmodifiableList(supported);
            this.knownNames = Collections.unmodifiableSet(knownNames);
            this.supportedNames = names.toArray(new String[0]);
            this.defaultNames = defaults.toArray(new String[0]);
        }
    }

    private static Suites load(Object[][] table, boolean tlcp, Map<String, HiTlsCipherSuite> byName,
            Map<Integer, HiTlsCipherSuite> byId) {
        List<HiTlsCipherSuite> supported = new ArrayList<>();
        Set<String> known = new HashSet<>();
        List<String> names = new ArrayList<>();
        List<String> defaults = new ArrayList<>();
        for (Object[] row : table) {
            int id = (Integer) row[0];
            if (TlsNative.cipherSuiteName(id) == null) {
                continue;
            }
            String name = (String) row[1];
            known.add(name);
            // Accept legacy names in fixed lists, but never offer or select them (RFC 10015 §§3-4).
            if (name.startsWith("TLS_DHE_") || name.startsWith("TLS_RSA_WITH_")) {
                continue;
            }
            HiTlsCipherSuite suite = new HiTlsCipherSuite(id, name, tlcp, (Boolean) row[2]);
            supported.add(suite);
            byName.put(suite.name, suite);
            byId.put(suite.id, suite);
            names.add(suite.name);
            if (suite.enabledByDefault) {
                defaults.add(suite.name);
            }
        }
        return new Suites(supported, known, names, defaults);
    }

    private static Suites suites(HiTlsFamily family) {
        return family.tlcp ? TLCP : TLS;
    }

    private HiTlsCipherSuite(int id, String name, boolean tlcp, boolean enabledByDefault) {
        this.id = id;
        this.name = name;
        this.enabledByDefault = enabledByDefault;
        int with = name.indexOf("_WITH_");
        this.tls13 = with < 0 && !tlcp;
        this.clientPair = tlcp && name.startsWith("TLS_ECDHE_");
        // The JDK's trust manager knows no name for the key exchanges of TLCP.
        this.authType = with < 0 ? "UNKNOWN" : name.substring("TLS_".length(), with);

        int tag = 16;
        if (tls13) {
            // inner content type + AEAD tag
            this.minOverhead = 1 + tag;
            this.maxOverhead = 1 + tag;
        } else if (name.contains("_CBC_")) {
            int mac = name.endsWith("_SHA384") ? 48 : name.endsWith("_SHA256") || tlcp ? 32 : 20;
            // explicit IV + MAC + padding
            this.minOverhead = 16 + mac + 1;
            this.maxOverhead = 16 + mac + MAX_CBC_PADDING;
        } else if (name.contains("CHACHA20")) {
            this.minOverhead = tag;
            this.maxOverhead = tag;
        } else {
            // explicit nonce + AEAD tag
            this.minOverhead = 8 + tag;
            this.maxOverhead = 8 + tag;
        }
    }

    /** Returns the suites of TLS and DTLS. */
    static List<HiTlsCipherSuite> supported() {
        return TLS.supported;
    }

    static String[] supportedNames(HiTlsFamily family) {
        return suites(family).supportedNames.clone();
    }

    static String[] defaultNames(HiTlsFamily family) {
        return suites(family).defaultNames.clone();
    }

    /** Returns the suite with the given standard name, or {@code null}. */
    static HiTlsCipherSuite forName(String name) {
        return BY_NAME.get(name);
    }

    /** Returns the suite with the given IANA value, or {@code null}. */
    static HiTlsCipherSuite forId(int id) {
        return BY_ID.get(id);
    }

    /**
     * Checks a list handed to {@code setEnabledCipherSuites} and returns a private copy.
     *
     * @throws IllegalArgumentException if the list or an entry is null or names a suite the
     *         family does not know
     */
    static String[] validate(String[] names, HiTlsFamily family) {
        if (names == null) {
            throw new IllegalArgumentException("Cipher suites must not be null");
        }
        String[] copy = names.clone();
        for (String name : copy) {
            if (name == null || !suites(family).knownNames.contains(name)) {
                throw new IllegalArgumentException("Unsupported cipher suite: " + name);
            }
        }
        return copy;
    }

    @Override
    public String toString() {
        return name;
    }
}
