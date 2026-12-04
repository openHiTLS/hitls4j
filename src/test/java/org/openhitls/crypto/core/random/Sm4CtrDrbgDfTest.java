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

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

import java.util.Arrays;
import java.util.List;

public class Sm4CtrDrbgDfTest extends BaseTest {
    private static List<DrbgTestVector> vectors() {
        return Arrays.asList(
                new DrbgTestVector(
                        "sm4-ctr-drbg-df-001",
                        0,
                        false,
                        1,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "",
                        "71",
                        new DrbgTestVector.Operation("generate", "", ""),
                        new DrbgTestVector.Operation("generate", "", "")),
                new DrbgTestVector(
                        "sm4-ctr-drbg-df-074",
                        0,
                        false,
                        15,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "53606d7a8794a1aebbc8d5e2effc091623",
                        "365bdd1fc136cae9dc9117bdd613cb",
                        new DrbgTestVector.Operation(
                                "generate", "", "9facb9c6d3e0edfa0714212e3b4855626f7c89"),
                        new DrbgTestVector.Operation(
                                "generate", "", "b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1")),
                new DrbgTestVector(
                        "sm4-ctr-drbg-df-087",
                        0,
                        false,
                        16,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "53606d7a8794a1aebbc8d5e2effc091623",
                        "12b8758de78654eda612bc8b22ebe405",
                        new DrbgTestVector.Operation(
                                "generate", "", "9facb9c6d3e0edfa0714212e3b4855626f7c89"),
                        new DrbgTestVector.Operation(
                                "reSeed",
                                "7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f",
                                "b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1"),
                        new DrbgTestVector.Operation(
                                "generate",
                                "",
                                "c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf9")),
                new DrbgTestVector(
                        "sm4-ctr-drbg-df-078",
                        0,
                        true,
                        16,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "53606d7a8794a1aebbc8d5e2effc091623",
                        "54a90d65f27112c8aa6a4169d1b30493",
                        new DrbgTestVector.Operation(
                                "generate",
                                "65727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf8",
                                "9facb9c6d3e0edfa0714212e3b4855626f7c89"),
                        new DrbgTestVector.Operation(
                                "generate",
                                "7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f",
                                "b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1")));
    }

    @Test
    public void testKnownAnswerVectors() {
        List<DrbgTestVector> rows = vectors();
        assertEquals(4, rows.size());
        for (DrbgTestVector row : rows) {
            DrbgTestSupport.check(row, DRBGImpl::evaluateSm4CtrDf);
        }
    }

    private static byte[] evaluateSm3() {
        byte[][] empty = {new byte[0]};
        return DRBGImpl.evaluateSm3(
                new byte[32], new byte[16], new byte[0], empty, empty, new boolean[] {false}, false, 32);
    }

    @Test
    public void testConcurrentGmContextIsolation() throws Exception {
        List<DrbgTestVector> rows = vectors();
        byte[] sm3Expected = evaluateSm3();
        DrbgTestSupport.runConcurrent(rows.size(), (worker, round) -> {
            // Start both algorithms together, then swap roles in the second round.
            if ((worker + round) % 2 == 0) {
                DrbgTestSupport.check(rows.get(worker), DRBGImpl::evaluateSm4CtrDf);
            } else {
                assertArrayEquals(sm3Expected, evaluateSm3());
            }
        });
    }

    @Test
    public void testValidatesInputsAndSingleGenerateLimit() {
        DrbgTestSupport.checkGmParameters(DRBGImpl::evaluateSm4CtrDf, 16);
    }
}
