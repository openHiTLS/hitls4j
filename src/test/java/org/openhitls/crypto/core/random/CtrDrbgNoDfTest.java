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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

import java.util.Arrays;
import java.util.List;

public class CtrDrbgNoDfTest extends BaseTest {
    private static List<DrbgTestVector> vectors() {
        return Arrays.asList(
                new DrbgTestVector(
                        "ctr-drbg-nodf-001",
                        128,
                        false,
                        64,
                        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                        "",
                        "",
                        "820574262532ad2926e0bbd198e2709ba188c61802355ae342b2fbb5ace41fc3dd1192d3d82fcabff17a9562"
                            + "f9355e133a2dbc4c328d7e16afd2ff3f9ccf992f",
                        new DrbgTestVector.Operation("generate", "", ""),
                        new DrbgTestVector.Operation("generate", "", ""),
                        new DrbgTestVector.Operation("generate", "", "")),
                new DrbgTestVector(
                        "ctr-drbg-nodf-031",
                        192,
                        false,
                        64,
                        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
                        "",
                        "131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a",
                        "a37889d0ce7263e1ab0b2bac9124d4b4fcbbf82f730c0f8649e68a659d438c902d0532a271f4940e4b19364c"
                            + "6f2bd244acb8f90f3b1ec764f4ede6af4a43a3d9",
                        new DrbgTestVector.Operation(
                                "generate",
                                "",
                                "4748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b"),
                        new DrbgTestVector.Operation(
                                "reSeed",
                                "3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465",
                                "48494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c"),
                        new DrbgTestVector.Operation(
                                "generate",
                                "",
                                "494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d"),
                        new DrbgTestVector.Operation(
                                "reSeed",
                                "7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3",
                                "4a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e"),
                        new DrbgTestVector.Operation(
                                "generate",
                                "",
                                "4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f")),
                new DrbgTestVector(
                        "ctr-drbg-nodf-046",
                        256,
                        true,
                        64,
                        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b"
                            + "2c2d2e2f",
                        "",
                        "131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e"
                            + "3f404142",
                        "ff0d3de88ebde0afa3330ddd2f17d8c30759519eb9818c53cb01e1b62bea7739fbf98e60088c7536074a29af"
                            + "01927ee38f3968dcfc40afdc414bb27f3bf6506b",
                        new DrbgTestVector.Operation(
                                "generate",
                                "1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a"
                                    + "4b4c4d4e",
                                "4748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172"
                                    + "73"),
                        new DrbgTestVector.Operation(
                                "generate",
                                "3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60616263646566676869"
                                    + "6a6b6c6d",
                                "48494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273"
                                    + "74"),
                        new DrbgTestVector.Operation(
                                "generate",
                                "5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788"
                                    + "898a8b8c",
                                "494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071727374"
                                    + "75")));
    }

    private static void check(DrbgTestVector vector) {
        DrbgTestSupport.check(vector,
                (entropy, nonce, personalization, operationEntropy, additional, reseed, predictionResistance, outputLength) ->
                        DRBGImpl.evaluateCtrNoDf(vector.keyBits, entropy, personalization, operationEntropy, additional,
                                reseed, predictionResistance, outputLength));
    }

    @Test
    public void testKnownAnswerVectors() {
        List<DrbgTestVector> rows = vectors();
        assertEquals(3, rows.size());
        for (DrbgTestVector row : rows) check(row);
    }

    @Test
    public void testConcurrentIsolation() throws Exception {
        List<DrbgTestVector> rows = vectors();
        DrbgTestSupport.runConcurrent(rows.size(), (worker, round) -> check(rows.get(worker)));
    }

    @Test
    public void testInvalidInputsAndMaximumRequest() {
        byte[][] empty = {new byte[0]};
        boolean[] generate = {false};
        assertEquals(65536, DRBGImpl.evaluateCtrNoDf(
                128, new byte[32], new byte[0], empty, empty, generate, false, 65536).length);
        for (int bits : new int[] {0, 129, 512}) {
            assertThrows(IllegalArgumentException.class, () ->
                    DRBGImpl.evaluateCtrNoDf(bits, new byte[32], new byte[0], empty, empty, generate, false, 1));
        }
        for (int length : new int[] {0, 65537}) {
            assertThrows(IllegalArgumentException.class, () ->
                    DRBGImpl.evaluateCtrNoDf(128, new byte[32], new byte[0], empty, empty, generate, false, length));
        }
        for (int size : new int[] {0, 16, 31, 33}) {
            assertThrows(IllegalArgumentException.class, () ->
                    DRBGImpl.evaluateCtrNoDf(128, new byte[size], new byte[0], empty, empty, generate, false, 1));
        }
        assertThrows(IllegalArgumentException.class, () ->
                DRBGImpl.evaluateCtrNoDf(128, new byte[32], new byte[0], empty, empty, generate, true, 1));
        assertThrows(IllegalArgumentException.class, () ->
                DRBGImpl.evaluateCtrNoDf(128, new byte[32], new byte[0],
                        new byte[][] {new byte[32]}, empty, new boolean[] {true}, false, 1));
    }
}
