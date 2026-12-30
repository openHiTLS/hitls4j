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

/**
 * The protocol families. A context belongs to one of them and so does everything it creates:
 * a connection never negotiates across families.
 */
enum HiTlsFamily {
    TLS(false, false),
    DTLS(true, false),
    /** GB/T 38636-2020. */
    TLCP(false, true),
    /** GM/T 0128-2023, TLCP over datagrams. */
    DTLCP(true, true);

    /** Whether records travel in datagrams rather than in a byte stream. */
    final boolean datagram;
    /**
     * Whether this is TLCP or DTLCP: one protocol version, SM2, SM3 and SM4 only, and two
     * certificates per side, one to sign and one to encrypt.
     */
    final boolean tlcp;

    HiTlsFamily(boolean datagram, boolean tlcp) {
        this.datagram = datagram;
        this.tlcp = tlcp;
    }
}
