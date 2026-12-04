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

package org.openhitls.crypto.core.asymmetric;

import org.openhitls.crypto.core.CryptoNative;
import org.openhitls.crypto.core.NativeResource;
import org.openhitls.crypto.core.NativeResourceUtil;
import org.openhitls.crypto.core.SensitiveDataUtil;
import org.openhitls.crypto.core.SensitiveDataUtil.KeyMaterial;
import org.openhitls.crypto.jce.provider.NativeLoader;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.util.Arrays;

public class DSAImpl extends NativeResource {
    private boolean parametersSet = false;
    private byte[] publicKey;
    private byte[] privateKey;
    private int hashAlgorithm = 4; // Default to SHA256

    public DSAImpl() {
        super(CryptoNative.dsaCreateContext(), DSAImpl::freeNativeContext);
    }

    public DSAImpl(byte[] publicKey, byte[] privateKey) {
        super(CryptoNative.dsaCreateContext(), DSAImpl::freeNativeContext);
        try {
            setKeys(publicKey, privateKey);
        } catch (RuntimeException | Error e) {
            NativeResourceUtil.closeSuppressing(this, e);
            throw e;
        }
    }

    private static void freeNativeContext(long nativeContext) {
        if (nativeContext != 0) {
            CryptoNative.dsaFreeContext(nativeContext);
        }
    }

    public void setKeys(byte[] publicKey, byte[] privateKey) {
        KeyMaterial keyMaterial = SensitiveDataUtil.copyKeyMaterial(publicKey, privateKey);
        boolean updated = false;
        try {
            CryptoNative.dsaSetKeys(nativeContext, keyMaterial.publicKey(), keyMaterial.privateKey());
            updated = true;
            SensitiveDataUtil.clear(this.privateKey);
            this.publicKey = keyMaterial.publicKey();
            this.privateKey = keyMaterial.privateKey();
        } finally {
            if (!updated) {
                keyMaterial.clearPrivate();
            }
        }
    }

    public void setParameters(byte[] p, byte[] q, byte[] g) {
        if (p == null || q == null || g == null) {
            throw new IllegalArgumentException("DSA parameters cannot be null");
        }

        // Set parameters in native context
        CryptoNative.dsaSetParameters(nativeContext, p, q, g);
        parametersSet = true;
    }

    public void generateKeyPair() {
        if (!parametersSet) {
            throw new IllegalStateException("DSA parameters must be set before generating key pair");
        }
        
        // Generate key pair
        byte[][] keyPair = CryptoNative.dsaGenerateKeyPair(nativeContext);
        if (keyPair == null || keyPair.length != 2) {
            throw new IllegalStateException("Failed to generate DSA key pair");
        }

        if (keyPair[0] == null || keyPair[1] == null) {
            SensitiveDataUtil.clear(keyPair.length > 1 ? keyPair[1] : null);
            throw new IllegalStateException("Generated DSA key pair is invalid");
        }

        byte[] oldPrivateKey = privateKey;
        publicKey = keyPair[0];
        privateKey = keyPair[1];
        SensitiveDataUtil.clear(oldPrivateKey);
    }

    public byte[] getPublicKey() {
        return publicKey != null ? publicKey.clone() : null;
    }

    public byte[] getPrivateKey() {
        return privateKey != null ? privateKey.clone() : null;
    }

    public void setHashAlgorithm(int hashAlg) {
        this.hashAlgorithm = hashAlg;
    }

    public byte[] sign(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Data to sign cannot be null");
        }
        if (privateKey == null) {
            throw new IllegalStateException("Private key not initialized");
        }
        return CryptoNative.dsaSign(nativeContext, data, hashAlgorithm);
    }

    public boolean verify(byte[] data, byte[] signature) {
        if (data == null || signature == null) {
            throw new IllegalArgumentException("Data and signature cannot be null");
        }
        if (publicKey == null) {
            throw new IllegalStateException("Public key not initialized");
        }
        return CryptoNative.dsaVerify(nativeContext, data, signature, hashAlgorithm);
    }

    /** DSA domain parameters and generation evidence for ACVP. */
    public static final class DomainParameters {
        private final BigInteger p;
        private final BigInteger q;
        private final BigInteger g;
        private final BigInteger h;
        private final byte[] seed;
        private final int counter;
        private final int index;

        private DomainParameters(byte[][] data, int index) {
            p = new BigInteger(1, data[0]);
            q = new BigInteger(1, data[1]);
            g = new BigInteger(1, data[2]);
            seed = data[3].clone();
            counter = ByteBuffer.wrap(data[4]).getInt();
            h = new BigInteger(1, data[5]);
            this.index = index;
        }

        public BigInteger getP() {
            return p;
        }

        public BigInteger getQ() {
            return q;
        }

        public BigInteger getG() {
            return g;
        }

        /** Returns the base used for unverifiable G, or zero for canonical G. */
        public BigInteger getH() {
            return h;
        }

        public byte[] getSeed() {
            return seed.clone();
        }

        public int getCounter() {
            return counter;
        }

        public int getIndex() {
            return index;
        }
    }

    private static String normalizeHash(String name) {
        if (name == null) {
            throw new IllegalArgumentException("Hash is required");
        }
        if (name.matches("SHA2-(224|256|384|512)")) {
            return "SHA-" + name.substring(5);
        }
        if ("SM3".equals(name) || name.matches("SHA-?(1|224|256|384|512)")) {
            return name;
        }
        throw new IllegalArgumentException("Unsupported DSA hash: " + name);
    }

    /** Generates ACVP parameters with unverifiable G for index -1 or canonical G for indices 0..255. */
    public static DomainParameters generateDomainParameters(int l, int n, String hash, int index, int seedLength) {
        boolean validSize = (l == 1024 && n == 160) || (l == 2048 && (n == 224 || n == 256))
                || (l == 3072 && n == 256);
        if (!validSize || index < -1 || index > 255 || seedLength < (n + 7) / 8 || seedLength > 256) {
            throw new IllegalArgumentException("Invalid DSA domain generation parameters");
        }
        NativeLoader.load();
        return new DomainParameters(CryptoNative.dsaDomainGenerate(l, n, normalizeHash(hash), index, seedLength), index);
    }

    private static byte[] toUnsignedBytes(byte[] value) {
        return value.length > 1 && value[0] == 0
                ? Arrays.copyOfRange(value, 1, value.length)
                : value;
    }

    /** Verifies P and Q against the supplied seed and counter. */
    public static boolean verifyPq(byte[] p, byte[] q, byte[] seed, int counter, String hash) {
        if (counter < 0 || p == null || q == null || seed == null || p.length == 0 || q.length == 0 || seed.length == 0) {
            return false;
        }
        NativeLoader.load();
        return CryptoNative.dsaDomainVerify(normalizeHash(hash), toUnsignedBytes(p), toUnsignedBytes(q),
                new byte[0], seed, counter, 0, true);
    }

    /** Performs partial G validation for index -1 or canonical validation with the supplied seed for indices 0..255. */
    public static boolean verifyG(byte[] p, byte[] q, byte[] g, byte[] seed, int index, String hash) {
        if (index < -1 || index > 255 || p == null || q == null || g == null
                || p.length == 0 || q.length == 0 || g.length == 0) {
            return false;
        }
        NativeLoader.load();
        return CryptoNative.dsaDomainVerify(normalizeHash(hash), toUnsignedBytes(p), toUnsignedBytes(q),
                toUnsignedBytes(g), seed == null ? new byte[0] : seed, 0, index, false);
    }
}
