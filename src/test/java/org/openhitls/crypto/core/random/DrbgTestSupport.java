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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;

final class DrbgTestSupport {
    private DrbgTestSupport() {
    }

    static byte[] hex(String value) {
        if (value.length() % 2 != 0) {
            throw new IllegalArgumentException("Hex string must contain whole bytes");
        }
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

    @FunctionalInterface
    interface Evaluator {
        byte[] evaluate(byte[] entropy, byte[] nonce, byte[] personalization,
                byte[][] operationEntropy, byte[][] additional, boolean[] reseed,
                boolean predictionResistance, int outputLength);
    }

    static void check(DrbgTestVector vector, Evaluator evaluator) {
        byte[] entropy = hex(vector.entropyInput), nonce = hex(vector.nonce);
        byte[] personalization = hex(vector.personalization);
        byte[][] operationEntropy = vector.operationEntropy(), additional = vector.additionalInput();
        boolean[] reseed = vector.reseedFlags();
        byte[] output = evaluator.evaluate(entropy, nonce, personalization, operationEntropy,
                additional, reseed, vector.predictionResistance, vector.outputBytes);
        assertArrayEquals(vector.id, hex(vector.expected), output);
        assertArrayEquals(hex(vector.entropyInput), entropy);
        assertArrayEquals(hex(vector.nonce), nonce);
        assertArrayEquals(hex(vector.personalization), personalization);
        assertTrue(Arrays.deepEquals(vector.operationEntropy(), operationEntropy));
        assertTrue(Arrays.deepEquals(vector.additionalInput(), additional));
        assertArrayEquals(vector.reseedFlags(), reseed);
    }

    static void runConcurrent(int workers, BiConsumer<Integer, Integer> operation) throws Exception {
        CyclicBarrier start = new CyclicBarrier(workers);
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        try {
            List<Callable<Void>> work = new ArrayList<>();
            for (int i = 0; i < workers; i++) {
                final int worker = i;
                work.add(() -> {
                    for (int round = 0; round < 2; round++) {
                        start.await(10, TimeUnit.SECONDS);
                        operation.accept(worker, round);
                    }
                    return null;
                });
            }
            for (Future<Void> task : pool.invokeAll(work, 30, TimeUnit.SECONDS)) {
                task.get();
            }
        } finally {
            pool.shutdownNow();
        }
    }

    static void checkGmParameters(Evaluator evaluator, int maxOutput) {
        byte[] entropy = new byte[32], nonce = new byte[16], empty = new byte[0];
        byte[][] noEntropy = {empty}, seed = {entropy};
        boolean[] generate = {false};
        assertEquals(1, evaluator.evaluate(entropy, nonce, empty, noEntropy, noEntropy, generate, false, 1).length);
        assertEquals(maxOutput, evaluator.evaluate(entropy, nonce, empty, noEntropy, noEntropy,
                generate, false, maxOutput).length);
        for (int length : new int[] {-1, 0, maxOutput + 1, 2 * maxOutput, Integer.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class,
                    () -> evaluator.evaluate(entropy, nonce, empty, noEntropy, noEntropy, generate, false, length));
        }
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(null, nonce, empty, noEntropy, noEntropy, generate, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(new byte[31], nonce, empty, noEntropy, noEntropy, generate, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, new byte[15], empty, noEntropy, noEntropy, generate, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, nonce, empty, seed, noEntropy, generate, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, nonce, empty, noEntropy, noEntropy, generate, true, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, nonce, empty, seed, noEntropy, new boolean[] {true}, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, nonce, empty, new byte[0][], noEntropy, generate, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, nonce, empty, new byte[][] {null}, noEntropy, generate, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, nonce, empty, noEntropy, new byte[][] {null}, generate, false, maxOutput));
        assertThrows(IllegalArgumentException.class,
                () -> evaluator.evaluate(entropy, nonce, empty, new byte[0][], new byte[0][], new boolean[0], false, maxOutput));
    }
}
