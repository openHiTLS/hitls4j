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

package org.openhitls.crypto.jce.random;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.security.SecureRandomSpi;

import org.openhitls.crypto.core.random.DRBGImpl;

/**
 * JCA SecureRandom SPI backed by the openHiTLS DRBG implementations.
 *
 * <p>The standard JCA name {@code DRBG} selects Hash_DRBG with SHA-256.
 * The nested classes expose the other openHiTLS mechanisms as provider-specific
 * SecureRandom algorithms.</p>
 */
public class DRBG extends SecureRandomSpi {
    private static final long serialVersionUID = 1L;

    private final String nativeAlgorithm;
    private transient DRBGImpl drbg;

    public DRBG() {
        this("HASH-DRBG-SHA-256");
    }

    protected DRBG(String nativeAlgorithm) {
        this.nativeAlgorithm = nativeAlgorithm;
        this.drbg = new DRBGImpl(nativeAlgorithm);
    }

    @Override
    protected void engineSetSeed(byte[] seed) {
        drbg.reseed(seed);
    }

    @Override
    protected void engineNextBytes(byte[] bytes) {
        drbg.nextBytes(bytes);
    }

    @Override
    protected byte[] engineGenerateSeed(int numBytes) {
        byte[] seed = new byte[numBytes];
        drbg.nextBytes(seed);
        return seed;
    }

    private void readObject(ObjectInputStream input) throws IOException, ClassNotFoundException {
        input.defaultReadObject();
        drbg = new DRBGImpl(nativeAlgorithm);
    }

    public static final class HashSHA1 extends DRBG {
        public HashSHA1() {
            super("HASH-DRBG-SHA-1");
        }
    }

    public static final class HashSHA224 extends DRBG {
        public HashSHA224() {
            super("HASH-DRBG-SHA-224");
        }
    }

    public static final class HashSHA256 extends DRBG {
        public HashSHA256() {
            super("HASH-DRBG-SHA-256");
        }
    }

    public static final class HashSHA384 extends DRBG {
        public HashSHA384() {
            super("HASH-DRBG-SHA-384");
        }
    }

    public static final class HashSHA512 extends DRBG {
        public HashSHA512() {
            super("HASH-DRBG-SHA-512");
        }
    }

    public static final class HashSM3 extends DRBG {
        public HashSM3() {
            super("HASH-DRBG-SM3");
        }
    }

    public static final class CtrAES128 extends DRBG {
        public CtrAES128() {
            super("CTR-DRBG-AES-128");
        }
    }

    public static final class CtrAES192 extends DRBG {
        public CtrAES192() {
            super("CTR-DRBG-AES-192");
        }
    }

    public static final class CtrAES256 extends DRBG {
        public CtrAES256() {
            super("CTR-DRBG-AES-256");
        }
    }

    public static final class CtrSM4 extends DRBG {
        public CtrSM4() {
            super("CTR-DRBG-SM4");
        }
    }
}
