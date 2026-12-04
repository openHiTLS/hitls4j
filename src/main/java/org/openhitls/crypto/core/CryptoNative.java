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

package org.openhitls.crypto.core;

public class CryptoNative {
    public static native byte[][] dsaDomainGenerate(int l, int n, String hash, int index, int seedLength);
    public static native boolean dsaDomainVerify(String hash, byte[] p, byte[] q, byte[] g,
        byte[] seed, int counter, int index, boolean verifyPq);
    public static native byte[][] rsaGenerateWithAuxiliarySeeds(int keyBits, byte[] exponent, byte[][] seeds);
    // Hash native methods
    public static native long messageDigestInit(String algorithm);
    public static native void messageDigestUpdate(long contextPtr, byte[] data, int offset, int length);
    public static native byte[] messageDigestFinal(long contextPtr);
    public static native void messageDigestReset(long contextPtr);
    public static native void messageDigestFree(long contextPtr);

    // HMAC native methods
    public static native long hmacInit(String algorithm, byte[] key);
    public static native void hmacUpdate(long contextPtr, byte[] data, int offset, int length);
    public static native byte[] hmacFinal(long contextPtr);
    public static native void hmacReinit(long contextPtr);
    public static native int hmacGetMacLength(long contextPtr);
    public static native void hmacFree(long contextPtr);

    // PBKDF2 native method
    public static native byte[] pbkdf2(String prfAlgorithm, byte[] password, byte[] salt,
                                       int iterationCount, int keyLength);

    // DRBG native methods
    public static native byte[] sm4CtrDrbgDf(byte[] entropy, byte[] nonce, byte[] personalization,
        byte[][] operationEntropy, byte[][] additionalInputs, boolean[] reseedOperations,
        boolean predictionResistance, int outputLength);
    public static native byte[] sm3Drbg(byte[] entropy, byte[] nonce, byte[] personalization,
        byte[][] operationEntropy, byte[][] additionalInputs, boolean[] reseedOperations,
        boolean predictionResistance, int outputLength);
    public static native byte[] ctrDrbgNoDf(int keyBits, byte[] entropy, byte[] personalization,
        byte[][] operationEntropy, byte[][] additionalInputs, boolean[] reseedOperations,
        boolean predictionResistance, int outputLength);
    public static native long drbgCreateContext(String algorithm);
    public static native void drbgGenerate(long contextPtr, byte[] output);
    public static native void drbgReseed(long contextPtr, byte[] additionalInput);
    public static native void drbgFreeContext(long contextPtr);

    // ECDSA native methods
    public static native long ecdsaCreateContext(String curveName);
    public static native void ecdsaFreeContext(long nativeRef);
    public static native void ecdsaSetKeys(long nativeRef, String curveName, byte[] publicKey, byte[] privateKey);
    public static native void ecdsaSetUserId(long nativeRef, byte[] userId);
    public static native byte[][] ecdsaGenerateKeyPair(long nativeRef, String curveName);
    public static native byte[] ecdsaEncrypt(long nativeRef, byte[] data);
    public static native byte[] ecdsaDecrypt(long nativeRef, byte[] encryptedData);
    public static native byte[] ecdsaSign(long nativeRef, byte[] data, int hashAlg);
    public static native boolean ecdsaVerify(long nativeRef, byte[] data, byte[] signature, int hashAlg);
    public static native byte[] ecdsaSignDigest(long nativeRef, byte[] digest);
    public static native boolean ecdsaVerifyDigest(long nativeRef, byte[] digest, byte[] signature);
    public static native byte[] ecEncodePublicKey(String curveName, byte[] publicKey);
    public static native byte[] ecEncodePrivateKey(String curveName, byte[] privateKey);
    public static native byte[][] ecDecodePublicKey(byte[] x509EncodedKey);
    public static native byte[][] ecDecodePrivateKey(byte[] pkcs8EncodedKey);

    // SM4 native methods
    public static native long symmetricCipherInit(String algorithm, String cipherMode, byte[] key, byte[] iv, int mode);
    public static native void symmetricCipherSetPadding(long contextPtr, int paddingType);
    public static native void symmetricCipherUpdate(long contextPtr, byte[] input, int inputOffset, int inputLen,
                                                    byte[] output, int outputOffset, int[] outLen);
    public static native byte[] symmetricCipherFinal(long contextPtr);
    public static native void symmetricCipherFree(long contextPtr);

    // GCM specific methods
    public static native void symmetricCipherSetAAD(long contextPtr, byte[] aad, int offset, int len);
    public static native void symmetricCipherSetTagLen(long contextPtr, int tagLen);
    public static native void symmetricCipherGetTag(long contextPtr, byte[] tag, int tagLen);

    // DSA native methods
    public static native long dsaCreateContext();
    public static native void dsaFreeContext(long nativeRef);
    public static native void dsaSetParameters(long nativeRef, byte[] p, byte[] q, byte[] g);
    public static native void dsaSetKeys(long nativeRef, byte[] publicKey, byte[] privateKey);
    public static native byte[][] dsaGenerateKeyPair(long nativeRef);
    public static native byte[] dsaSign(long nativeRef, byte[] data, int hashAlg);
    public static native boolean dsaVerify(long nativeRef, byte[] data, byte[] signature, int hashAlg);

    // RSA native methods
    public static native long rsaCreateContext();
    public static native void rsaFreeContext(long nativeRef);
    public static native void rsaSetParameters(long nativeRef, byte[] e, int keyBits);
    public static native void rsaSetPublicKey(long nativeRef, byte[] modulus, byte[] publicExponent);
    public static native void rsaSetPrivateKey(long nativeRef, byte[] modulus, byte[] privateExponent,
                                               byte[] publicExponent, byte[] primeP, byte[] primeQ,
                                               byte[] primeExponentP, byte[] primeExponentQ,
                                               byte[] crtCoefficient);
    public static native void rsaSetPadding(long nativeRef, int paddingMode);
    public static native byte[][] rsaGenerateKeyPair(long nativeRef);
    public static native byte[] rsaSign(long nativeRef, byte[] data, String digestAlgorithm);
    public static native boolean rsaVerify(long nativeRef, byte[] data, byte[] signature, String digestAlgorithm);
    public static native byte[] rsaSignDigest(long nativeRef, byte[] digest, String digestAlgorithm);
    public static native boolean rsaVerifyDigest(long nativeRef, byte[] digest, byte[] signature, String digestAlgorithm);
    public static native byte[] rsaEncrypt(long nativeRef, byte[] data);
    public static native byte[] rsaDecrypt(long nativeRef, byte[] encryptedData);
    public static native byte[] rsaEncodePublicKey(byte[] modulus, byte[] publicExponent);
    public static native byte[] rsaEncodePrivateKey(byte[] modulus, byte[] privateExponent, byte[] publicExponent,
                                                    byte[] primeP, byte[] primeQ,
                                                    byte[] primeExponentP, byte[] primeExponentQ,
                                                    byte[] crtCoefficient);
    public static native byte[][] rsaDecodePublicKey(byte[] x509EncodedKey);
    public static native byte[][] rsaDecodePrivateKey(byte[] encodedKey);

    // Add PSS support
    public static native byte[] rsaSignPSS(long nativeRef, byte[] data, String digestAlgorithm,
                                           String mgf1Algorithm, int saltLength, int trailerField);
    public static native boolean rsaVerifyPSS(long nativeRef, byte[] data, byte[] signature,
                                              String digestAlgorithm, String mgf1Algorithm,
                                              int saltLength, int trailerField);
    public static native byte[] rsaSignDigestPSS(long nativeRef, byte[] digest, String digestAlgorithm,
                                                 String mgf1Algorithm, int saltLength, int trailerField);
    public static native boolean rsaVerifyDigestPSS(long nativeRef, byte[] digest, byte[] signature,
                                                    String digestAlgorithm, String mgf1Algorithm,
                                                    int saltLength, int trailerField);

    // MLDSA native methods
    public static native long mldsaCreateContext(String parameterSet);
    public static native byte[][] mldsaGenerateKeyPair(long nativeRef, String parameterSet);
    public static native void mldsaSetKeys(long nativeRef, byte[] publicKey, byte[] privateKey);
    public static native void mldsaFreeContext(long contextPtr);
    public static native byte[] mldsaSign(long nativeRef, byte[] data, int hashAlgorithm);
    public static native boolean mldsaVerify(long nativeRef, byte[] data, byte[] signature, int hashAlgorithm);
    public static native void mldsaSetDeterministic(long nativeRef, boolean deterministic);
    public static native void mldsaSetPreHash(long nativeRef, boolean preHash);
    public static native void mldsaSetExternalMuFlag(long nativeRef, boolean externalMuFlag);
    public static native void mldsaSetCxt(long nativeRef, byte[] context);

    // MLKEM native methods
    public static native long mlkemCreateContext(String parameterSet);
    public static native byte[][] mlkemGenerateKeyPair(long nativeRef, String parameterSet);
    public static native void mlkemSetKeys(long nativeRef, byte[] ek, byte[] dk);
    public static native void mlkemFreeContext(long contextPtr);
    public static native byte[][] mlkemEncapsulate(long nativeRef);
    public static native byte[] mlkemDecapsulate(long nativeRef, byte[] encryptedData);

    // SLHDSA native methods
    public static native long slhdsaCreateContext(String parameterSet);
    public static native byte[][] slhdsaGenerateKeyPair(long nativeRef, String parameterSet);
    public static native void slhdsaSetKeys(long nativeRef, byte[] publicKey, byte[] privateKey);
    public static native void slhdsaFreeContext(long contextPtr);
    public static native byte[] slhdsaSign(long nativeRef, byte[] data, int hashAlgorithm);
    public static native boolean slhdsaVerify(long nativeRef, byte[] data, byte[] signature, int hashAlgorithm);
    public static native void slhdsaSetDeterministic(long nativeRef, boolean deterministic);
    public static native void slhdsaSetPreHash(long nativeRef, boolean preHash);
    public static native void slhdsaSetCxt(long nativeRef, byte[] context);
    // FrodoKEM native methods
    public static native long frodoKemCreateContext(String parameterSet);
    public static native byte[][] frodoKemGenerateKeyPair(long nativeRef, String parameterSet);
    public static native void frodoKemSetKeys(long nativeRef, byte[] ek, byte[] dk);
    public static native void frodoKemFreeContext(long contextPtr);
    public static native byte[][] frodoKemEncapsulate(long nativeRef);
    public static native byte[] frodoKemDecapsulate(long nativeRef, byte[] encryptedData);

    // Classic McEliece native methods
    public static native long mcelieceCreateContext(String parameterSet);
    public static native byte[][] mcelieceGenerateKeyPair(long nativeRef, String parameterSet);
    public static native void mcelieceSetKeys(long nativeRef, byte[] ek, byte[] dk);
    public static native void mcelieceFreeContext(long contextPtr);
    public static native byte[][] mcelieceEncapsulate(long nativeRef);
    public static native byte[] mcelieceDecapsulate(long nativeRef, byte[] encryptedData);

    // LMS native methods
    public static native long lmsCreateContext(String lmsType, String otsType);
    public static native void lmsSetPublicKey(long nativeRef, byte[] publicKey);
    public static native boolean lmsVerify(long nativeRef, byte[] data, byte[] signature);
    public static native void lmsFreeContext(long nativeRef);

    // HSS native methods
    public static native long hssCreateContext(String[] lmsTypes, String[] otsTypes);
    public static native void hssSetPublicKey(long nativeRef, byte[] publicKey);
    public static native boolean hssVerify(long nativeRef, byte[] data, byte[] signature);
    public static native void hssFreeContext(long nativeRef);

    // XMSS native methods
    public static native long xmssCreateContext(String parameterSet);
    public static native byte[][] xmssGenerateKeyPair(long nativeRef);
    public static native void xmssSetPublicKey(long nativeRef, byte[] publicKey);
    public static native void xmssSetPrivateKey(long nativeRef, byte[] privateKey);
    public static native byte[][] xmssSignAndExportState(long nativeRef, byte[] data);
    public static native boolean xmssVerify(long nativeRef, byte[] data, byte[] signature);
    public static native void xmssFreeContext(long nativeRef);

    // XMSSMT native methods
    public static native long xmssmtCreateContext(String parameterSet);
    public static native byte[][] xmssmtGenerateKeyPair(long nativeRef);
    public static native void xmssmtSetPublicKey(long nativeRef, byte[] publicKey);
    public static native void xmssmtSetPrivateKey(long nativeRef, byte[] privateKey);
    public static native byte[][] xmssmtSignAndExportState(long nativeRef, byte[] data);
    public static native boolean xmssmtVerify(long nativeRef, byte[] data, byte[] signature);
    public static native void xmssmtFreeContext(long nativeRef);
}
