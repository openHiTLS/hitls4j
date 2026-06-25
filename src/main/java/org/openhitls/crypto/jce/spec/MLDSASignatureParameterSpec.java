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

package org.openhitls.crypto.jce.spec;

import java.security.spec.AlgorithmParameterSpec;

public class MLDSASignatureParameterSpec implements AlgorithmParameterSpec {
    private static final int MAX_CONTEXT_LENGTH = 255;

    private final boolean deterministic;  // CRYPT_CTRL_SET_DETERMINISTIC_FLAG
    private final boolean preHash;        // CRYPT_CTRL_SET_PREHASH_FLAG
    private final boolean encodeFlag;     // CRYPT_CTRL_SET_MLDSA_ENCODE_FLAG
    private final boolean externalMuFlag; // CRYPT_CTRL_SET_MLDSA_MUMSG_FLAG
    private final byte[] context;         // Additional context

    public MLDSASignatureParameterSpec(boolean deterministic, boolean preHash, boolean encodeFlag,
                                       boolean externalMuFlag, byte[] context) {
        this.deterministic = deterministic;
        this.preHash = preHash;
        this.encodeFlag = encodeFlag;
        this.externalMuFlag = externalMuFlag;
        if (context != null && context.length > MAX_CONTEXT_LENGTH) {
            throw new IllegalArgumentException("ML-DSA context must be at most 255 bytes");
        }
        this.context = context == null ? null : context.clone();
    }

    public MLDSASignatureParameterSpec(boolean deterministic, boolean preHash, boolean externalMuFlag,
                                       byte[] context) {
        this(deterministic, preHash, false, externalMuFlag, context);
    }

    public boolean isDeterministic() {
        return deterministic;
    }

    public boolean isPreHash() {
        return preHash;
    }

    public boolean isEncodeFlag() {
        return encodeFlag;
    }

    public boolean isExternalMuFlag() {
        return externalMuFlag;
    }

    public byte[] getContext() {
        return context == null ? null : context.clone();
    }
}
