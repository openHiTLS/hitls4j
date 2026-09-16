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

package org.openhitls.crypto.core.random;

import org.openhitls.crypto.core.CryptoNative;
import org.openhitls.crypto.core.NativeResource;

import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Native openHiTLS deterministic random bit generator context.
 */
public final class DRBGImpl extends NativeResource {
    private final ReentrantReadWriteLock lifecycleLock = new ReentrantReadWriteLock();
    private final Lock useLock = lifecycleLock.readLock();
    private final Lock closeLock = lifecycleLock.writeLock();

    @FunctionalInterface
    private interface DrbgOperation {
        void run(long nativeContext);
    }

    public DRBGImpl(String algorithm) {
        super(createContext(algorithm), CryptoNative::drbgFreeContext);
    }

    private static long createContext(String algorithm) {
        if (algorithm == null) {
            throw new IllegalArgumentException("DRBG algorithm cannot be null");
        }
        return CryptoNative.drbgCreateContext(algorithm);
    }

    public void nextBytes(byte[] output) {
        if (output == null) {
            throw new NullPointerException("Output cannot be null");
        }
        withOpenContext(context -> CryptoNative.drbgGenerate(context, output));
    }

    public void reseed(byte[] additionalInput) {
        if (additionalInput == null) {
            throw new NullPointerException("Seed cannot be null");
        }
        withOpenContext(context -> CryptoNative.drbgReseed(context, additionalInput));
    }

    private void withOpenContext(DrbgOperation operation) {
        useLock.lock();
        try {
            operation.run(requireOpenNativeContext());
        } finally {
            useLock.unlock();
        }
    }

    @Override
    public void close() {
        closeLock.lock();
        try {
            super.close();
        } finally {
            closeLock.unlock();
        }
    }
}
