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
import org.openhitls.crypto.jce.provider.NativeLoader;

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

    /**
     * Evaluates an AES CTR-DRBG NoDF test vector with caller-supplied entropy.
     * Executes operations in order and returns the last generate output. True flags
     * select reseed; false flags select generate. NoDF has no nonce. Each reseed
     * and prediction-resistant generate consumes exactly one seed-length entropy
     * input. Other generate operations require an empty entropy input.
     * All lengths are in bytes except keyBits. Inputs are not modified.
     * This test interface must not be used as an entropy source.
     */
    public static byte[] evaluateCtrNoDf(int keyBits, byte[] entropy, byte[] personalization,
            byte[][] operationEntropy, byte[][] additionalInputs, boolean[] reseedOperations,
            boolean predictionResistance, int outputLength) {
        NativeLoader.load();
        return CryptoNative.ctrDrbgNoDf(keyBits, entropy, personalization, operationEntropy,
                additionalInputs, reseedOperations, predictionResistance, outputLength);
    }

    /**
     * Evaluates an SM3 DRBG test vector using GM/T 0105-2021 rules.
     * Returns the final generate output after executing operations in array order.
     * True operation flags mean reseed; false flags mean generate. Instantiation
     * requires at least 32 entropy bytes and 16 nonce bytes. Each reseed or
     * prediction-resistant generate consumes its supplied entropy (at least
     * 32 bytes); ordinary generate operations require empty entropy. Output
     * length is 1..32 bytes per generate, without splitting a request. Wall-clock
     * reseeding is disabled for deterministic evaluation. Inputs are not modified.
     * This interface supplies test entropy and must not be used as an entropy source.
     */
    public static byte[] evaluateSm3(byte[] entropy, byte[] nonce, byte[] personalization,
            byte[][] operationEntropy, byte[][] additionalInputs, boolean[] reseedOperations,
            boolean predictionResistance, int outputLength) {
        NativeLoader.load();
        return CryptoNative.sm3Drbg(entropy, nonce, personalization, operationEntropy,
                additionalInputs, reseedOperations, predictionResistance, outputLength);
    }

    /**
     * Evaluates an SM4 CTR-DRBG test vector with the derivation function enabled.
     * Executes operations in order and returns the last generate output. True
     * flags select reseed, false flags select generate. Instantiation requires
     * at least 32 entropy bytes and 16 nonce bytes. Reseed and prediction-resistant
     * generate require at least 32 operation entropy bytes; ordinary generate
     * requires empty operation entropy. Output length is 1..16 bytes per generate
     * without request splitting. Wall-clock reseeding is disabled on this local
     * context. Inputs are not modified. This test-entropy interface must not be
     * used as an entropy source. Requires openHiTLS DRBG_GM, DRBG_CTR and SM4.
     */
    public static byte[] evaluateSm4CtrDf(byte[] entropy, byte[] nonce, byte[] personalization,
            byte[][] operationEntropy, byte[][] additionalInputs, boolean[] reseedOperations,
            boolean predictionResistance, int outputLength) {
        NativeLoader.load();
        return CryptoNative.sm4CtrDrbgDf(entropy, nonce, personalization, operationEntropy,
                additionalInputs, reseedOperations, predictionResistance, outputLength);
    }
}
