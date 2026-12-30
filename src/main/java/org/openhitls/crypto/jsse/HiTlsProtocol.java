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

import org.openhitls.crypto.core.TlsNative;

/** Protocol version names of the protocol families. */
final class HiTlsProtocol {
    static final String TLS13 = "TLSv1.3";
    static final String TLS12 = "TLSv1.2";
    static final String DTLS13 = "DTLSv1.3";
    static final String DTLS12 = "DTLSv1.2";
    static final String TLCP11 = "TLCPv1.1";
    static final String DTLCP11 = "DTLCPv1.1";
    /** Name reported by a session before a protocol version has been negotiated. */
    static final String NONE = "NONE";

    private static final String[] TLS_PROTOCOLS = {TLS13, TLS12};
    private static final String[] DTLS_PROTOCOLS = {DTLS13, DTLS12};
    private static final String[] TLCP_PROTOCOLS = {TLCP11};
    private static final String[] DTLCP_PROTOCOLS = {DTLCP11};

    private HiTlsProtocol() {
    }

    private static String[] protocols(HiTlsFamily family) {
        switch (family) {
            case DTLS:
                return DTLS_PROTOCOLS;
            case TLCP:
                return TLCP_PROTOCOLS;
            case DTLCP:
                return DTLCP_PROTOCOLS;
            default:
                return TLS_PROTOCOLS;
        }
    }

    /** Returns the protocols of a family, newest first. */
    static String[] supported(HiTlsFamily family) {
        return protocols(family).clone();
    }

    /**
     * Returns the name of a version in wire representation, or {@link #NONE}. The family tells
     * TLCP from DTLCP, which share their version number.
     */
    static String name(int version, HiTlsFamily family) {
        switch (version) {
            case TlsNative.VERSION_TLS13:
                return TLS13;
            case TlsNative.VERSION_TLS12:
                return TLS12;
            case TlsNative.VERSION_DTLS13:
                return DTLS13;
            case TlsNative.VERSION_DTLS12:
                return DTLS12;
            case TlsNative.VERSION_TLCP11:
                return family.datagram ? DTLCP11 : TLCP11;
            default:
                return NONE;
        }
    }

    static boolean is13(String protocol) {
        return TLS13.equals(protocol) || DTLS13.equals(protocol);
    }

    static boolean is13(int version) {
        return version == TlsNative.VERSION_TLS13 || version == TlsNative.VERSION_DTLS13;
    }

    /**
     * Checks a list handed to {@code setEnabledProtocols} and returns a private copy.
     *
     * @throws IllegalArgumentException if the list or an entry is null or names a protocol the
     *         family does not support
     */
    static String[] validate(String[] protocols, HiTlsFamily family) {
        if (protocols == null) {
            throw new IllegalArgumentException("Protocols must not be null");
        }
        String[] copy = protocols.clone();
        String[] supported = protocols(family);
        for (String protocol : copy) {
            boolean found = false;
            for (String candidate : supported) {
                if (candidate.equals(protocol)) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                throw new IllegalArgumentException("Unsupported protocol: " + protocol);
            }
        }
        return copy;
    }

    static boolean contains(String[] protocols, String protocol) {
        for (String candidate : protocols) {
            if (candidate.equals(protocol)) {
                return true;
            }
        }
        return false;
    }
}
