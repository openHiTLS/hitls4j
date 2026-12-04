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

import static org.openhitls.crypto.core.random.DrbgTestSupport.hex;

import java.util.Arrays;
import java.util.List;

final class DrbgTestVector {
    final String id;
    final int keyBits;
    final boolean predictionResistance;
    final int outputBytes;
    final String entropyInput;
    final String nonce;
    final String personalization;
    final List<Operation> operations;
    final String expected;

    static final class Operation {
        final String type;
        final String entropyInput;
        final String additionalInput;

        Operation(String type, String entropyInput, String additionalInput) {
            this.type = type;
            this.entropyInput = entropyInput;
            this.additionalInput = additionalInput;
        }
    }

    DrbgTestVector(
            String id,
            int keyBits,
            boolean predictionResistance,
            int outputBytes,
            String entropyInput,
            String nonce,
            String personalization,
            String expected,
            Operation... operations) {
        this.id = id;
        this.keyBits = keyBits;
        this.predictionResistance = predictionResistance;
        this.outputBytes = outputBytes;
        this.entropyInput = entropyInput;
        this.nonce = nonce;
        this.personalization = personalization;
        this.expected = expected;
        this.operations = Arrays.asList(operations);
    }

    boolean[] reseedFlags() {
        boolean[] flags = new boolean[operations.size()];
        for (int i = 0; i < flags.length; i++) flags[i] = "reSeed".equals(operations.get(i).type);
        return flags;
    }

    byte[][] operationEntropy() {
        byte[][] values = new byte[operations.size()][];
        for (int i = 0; i < values.length; i++) values[i] = hex(operations.get(i).entropyInput);
        return values;
    }

    byte[][] additionalInput() {
        byte[][] values = new byte[operations.size()][];
        for (int i = 0; i < values.length; i++) values[i] = hex(operations.get(i).additionalInput);
        return values;
    }

}
