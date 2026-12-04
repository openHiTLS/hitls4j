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

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

import java.util.Arrays;
import java.util.List;

public class Sm3DrbgTest extends BaseTest {
    // GM reseed uses 0x01 || entropy || V || additional_input.
    private static List<DrbgTestVector> vectors() {
        return Arrays.asList(
                new DrbgTestVector(
                        "sm3-drbg-gm-001",
                        0,
                        false,
                        16,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "",
                        "1f0cb8724c0ca108a4c382eefcaaf3b4",
                        new DrbgTestVector.Operation("generate", "", ""),
                        new DrbgTestVector.Operation("generate", "", "")),
                new DrbgTestVector(
                        "sm3-drbg-gm-075",
                        0,
                        false,
                        32,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "53606d7a8794a1aebbc8d5e2effc091623",
                        "f0905441ce64a9a4c9bde14807e71dd899df51c0213964bc15cbdda9a3a655fb",
                        new DrbgTestVector.Operation(
                                "generate", "", "9facb9c6d3e0edfa0714212e3b4855626f7c89"),
                        new DrbgTestVector.Operation(
                                "generate", "", "b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1")),
                new DrbgTestVector(
                        "sm3-drbg-gm-087",
                        0,
                        false,
                        32,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "53606d7a8794a1aebbc8d5e2effc091623",
                        "2bd14fe2c44e7254f997f7f8da2d96b07885b30a985ea45ad99ec34cd5f17796",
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
                        "sm3-drbg-gm-077",
                        0,
                        true,
                        31,
                        "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a",
                        "2b3845525f6c798693a0adbac7d4e1ee",
                        "53606d7a8794a1aebbc8d5e2effc091623",
                        "164ec6d4a51bb9684984e44c3c2c4ad681f9882c91f34475ad29a684044fc4",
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
            DrbgTestSupport.check(row, DRBGImpl::evaluateSm3);
        }
    }

    @Test
    public void testConcurrentIsolation() throws Exception {
        List<DrbgTestVector> rows = vectors();
        DrbgTestSupport.runConcurrent(rows.size(),
                (worker, round) -> DrbgTestSupport.check(rows.get(worker), DRBGImpl::evaluateSm3));
    }

    @Test
    public void testRejectsInvalidVectorsAndDoesNotSplitGenerateRequests() {
        DrbgTestSupport.checkGmParameters(DRBGImpl::evaluateSm3, 32);
    }
}
