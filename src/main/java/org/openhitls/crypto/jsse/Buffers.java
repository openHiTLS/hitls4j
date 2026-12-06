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

import java.nio.Buffer;

/**
 * The {@link Buffer} operations that {@code ByteBuffer} overrides with a covariant return type
 * since Java 9. A direct call compiled on a newer JDK links against the override and fails with
 * {@code NoSuchMethodError} on Java 8; going through {@code Buffer} links everywhere.
 */
final class Buffers {
    private Buffers() {
    }

    static void limit(Buffer buffer, int limit) {
        buffer.limit(limit);
    }

    static void clear(Buffer buffer) {
        buffer.clear();
    }

    static void flip(Buffer buffer) {
        buffer.flip();
    }

    /** Moves the position forward by {@code count}. */
    static void advance(Buffer buffer, int count) {
        buffer.position(buffer.position() + count);
    }
}
