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

package org.openhitls.crypto.jce.provider;

import org.openhitls.crypto.jce.cipher.SM4Cipher;
import org.openhitls.crypto.jce.cipher.AESCipher;
import org.openhitls.crypto.jce.cipher.RSACipher;
import java.security.Provider;
import org.openhitls.crypto.jce.key.generator.ECKeyPairGenerator;
import org.openhitls.crypto.jce.key.factory.ECKeyFactory;
import org.openhitls.crypto.jce.cipher.SM2Cipher;
import org.openhitls.crypto.jce.kdf.PBKDF2SecretKeyFactory;
import org.openhitls.crypto.jce.key.generator.SymmetricCipherKeyGenerator;
import org.openhitls.crypto.jce.random.DRBG;

public final class HiTls4jProvider extends Provider {
    public static final String PROVIDER_NAME = "HITLS4J";
    public static final double VERSION = 1.0;
    public static final String INFO = "HiTls4j Cryptographic Provider v1.0";

    public static class SM4CipherImpl extends SM4Cipher {
        public SM4CipherImpl() {
            super();
        }
    }

    public static class AESCipherImpl extends AESCipher {
        public AESCipherImpl() {
            super();
        }
    }

    public static class RSACipherImpl extends RSACipher {
        public RSACipherImpl() {
            super();
        }
    }

    static {
        // Load native libraries
        NativeLoader.load();
    }

    public HiTls4jProvider() {
        super(PROVIDER_NAME, VERSION, INFO);
        registerAlgorithms();
    }

    private void registerAlgorithms() {

        // Register symmetric ciphers
        put("Cipher.SM4", SM4CipherImpl.class.getName());
        put("Cipher.SM4 SupportedModes", "ECB|CBC|CTR|GCM|CFB|OFB|XTS");
        put("Cipher.SM4 SupportedPaddings", "NOPADDING|PKCS5PADDING|PKCS7PADDING|ZEROSPADDING|ISO7816PADDING|X923PADDING");
        put("Cipher.AES", AESCipherImpl.class.getName());
        put("Cipher.AES SupportedModes", "ECB|CBC|CTR|GCM");
        put("Cipher.AES SupportedPaddings", "NOPADDING|PKCS5PADDING|PKCS7PADDING|ZEROSPADDING|ISO7816PADDING|X923PADDING");

        // Register RSA cipher
        put("Cipher.RSA", RSACipherImpl.class.getName());
        put("Cipher.RSA SupportedModes", "ECB");
        put("Cipher.RSA SupportedPaddings", "PKCS1PADDING|NOPADDING");

        // Register RSA cipher transformations
        put("Cipher.RSA/ECB/PKCS1PADDING", RSACipherImpl.class.getName());
        put("Cipher.RSA/ECB/NOPADDING", RSACipherImpl.class.getName());

        // DSA functionality
        put("KeyPairGenerator.DSA", "org.openhitls.crypto.jce.key.generator.DSAKeyPairGenerator");
        put("Signature.DSA", "org.openhitls.crypto.jce.signer.DSASigner");
        put("Signature.SHA1withDSA", "org.openhitls.crypto.jce.signer.DSASigner$SHA1withDSA");
        put("Signature.SHA224withDSA", "org.openhitls.crypto.jce.signer.DSASigner$SHA224withDSA");
        put("Signature.SHA256withDSA", "org.openhitls.crypto.jce.signer.DSASigner$SHA256withDSA");
        put("Signature.SHA384withDSA", "org.openhitls.crypto.jce.signer.DSASigner$SHA384withDSA");
        put("Signature.SHA512withDSA", "org.openhitls.crypto.jce.signer.DSASigner$SHA512withDSA");
        put("AlgorithmParameters.DSA", "org.openhitls.crypto.jce.param.DSAParameters");

        // RSA functionality
        put("KeyPairGenerator.RSA", "org.openhitls.crypto.jce.key.generator.RSAKeyPairGenerator");
        put("KeyFactory.RSA", "org.openhitls.crypto.jce.key.factory.RSAKeyFactory");
        put("Signature.SHA1withRSA", "org.openhitls.crypto.jce.signer.RSASigner$SHA1withRSA");
        put("Signature.SHA224withRSA", "org.openhitls.crypto.jce.signer.RSASigner$SHA224withRSA");
        put("Signature.SHA256withRSA", "org.openhitls.crypto.jce.signer.RSASigner$SHA256withRSA");
        put("Signature.SHA384withRSA", "org.openhitls.crypto.jce.signer.RSASigner$SHA384withRSA");
        put("Signature.SHA512withRSA", "org.openhitls.crypto.jce.signer.RSASigner$SHA512withRSA");
        put("Signature.SM3withRSA", "org.openhitls.crypto.jce.signer.RSASigner$SM3withRSA");
        put("Alg.Alias.Signature.SHA1withRSAEncryption", "SHA1withRSA");
        put("Alg.Alias.Signature.SHA224withRSAEncryption", "SHA224withRSA");
        put("Alg.Alias.Signature.SHA256withRSAEncryption", "SHA256withRSA");
        put("Alg.Alias.Signature.SHA384withRSAEncryption", "SHA384withRSA");
        put("Alg.Alias.Signature.SHA512withRSAEncryption", "SHA512withRSA");
        put("Alg.Alias.Signature.1.2.840.113549.1.1.5", "SHA1withRSA");
        put("Alg.Alias.Signature.1.2.840.113549.1.1.14", "SHA224withRSA");
        put("Alg.Alias.Signature.1.2.840.113549.1.1.11", "SHA256withRSA");
        put("Alg.Alias.Signature.1.2.840.113549.1.1.12", "SHA384withRSA");
        put("Alg.Alias.Signature.1.2.840.113549.1.1.13", "SHA512withRSA");

        // RSA PSS Signatures
        put("Signature.SHA224withRSA/PSS", "org.openhitls.crypto.jce.signer.RSASigner$SHA224withRSAPSS");
        put("Signature.SHA256withRSA/PSS", "org.openhitls.crypto.jce.signer.RSASigner$SHA256withRSAPSS");
        put("Signature.SHA384withRSA/PSS", "org.openhitls.crypto.jce.signer.RSASigner$SHA384withRSAPSS");
        put("Signature.SHA512withRSA/PSS", "org.openhitls.crypto.jce.signer.RSASigner$SHA512withRSAPSS");

        put("AlgorithmParameters.RSA", "org.openhitls.crypto.jce.param.RSAParameters");

        put("Cipher.SM2", SM2Cipher.class.getName());
        put("KeyPairGenerator.EC", ECKeyPairGenerator.class.getName());
        put("KeyFactory.EC", ECKeyFactory.class.getName());
        put("AlgorithmParameters.EC", "org.openhitls.crypto.jce.param.ECParameters");
        put("KeyPairGenerator.SM2", ECKeyPairGenerator.SM2.class.getName());
        put("KeyFactory.SM2", ECKeyFactory.SM2.class.getName());
        put("KeyPairGenerator.ECDSA", ECKeyPairGenerator.ECDSA.class.getName());
        put("KeyFactory.ECDSA", ECKeyFactory.ECDSA.class.getName());

        // Register specific transformations
        // ECB mode
        put("Cipher.AES/ECB/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/ECB/NOPADDING");
        put("Cipher.AES/ECB/PKCS5PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/ECB/PKCS5PADDING");
        put("Cipher.AES/ECB/PKCS7PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/ECB/PKCS7PADDING");
        put("Cipher.AES/ECB/ZEROSPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/ECB/ZEROSPADDING");
        put("Cipher.AES/ECB/ISO7816PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/ECB/ISO7816PADDING");
        put("Cipher.AES/ECB/X923PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/ECB/X923PADDING");

        // CBC mode
        put("Cipher.AES/CBC/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/CBC/NOPADDING");
        put("Cipher.AES/CBC/PKCS5PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/CBC/PKCS5PADDING");
        put("Cipher.AES/CBC/PKCS7PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/CBC/PKCS7PADDING");
        put("Cipher.AES/CBC/ZEROSPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/CBC/ZEROSPADDING");
        put("Cipher.AES/CBC/ISO7816PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/CBC/ISO7816PADDING");
        put("Cipher.AES/CBC/X923PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/CBC/X923PADDING");

        // CTR mode (stream cipher, no padding needed)
        put("Cipher.AES/CTR/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/CTR/NOPADDING");

        // GCM mode (authenticated encryption)
        put("Cipher.AES/GCM/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$AESCipherOidImpl AES/GCM/NOPADDING");


        // Register specific transformations
        // ECB mode
        put("Cipher.SM4/ECB/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/ECB/NOPADDING");
        put("Cipher.SM4/ECB/PKCS5PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/ECB/PKCS5PADDING");
        put("Cipher.SM4/ECB/PKCS7PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/ECB/PKCS7PADDING");
        put("Cipher.SM4/ECB/ZEROSPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/ECB/ZEROSPADDING");
        put("Cipher.SM4/ECB/ISO7816PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/ECB/ISO7816PADDING");
        put("Cipher.SM4/ECB/X923PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/ECB/X923PADDING");

        // CBC mode
        put("Cipher.SM4/CBC/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CBC/NOPADDING");
        put("Cipher.SM4/CBC/PKCS5PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CBC/PKCS5PADDING");
        put("Cipher.SM4/CBC/PKCS7PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CBC/PKCS7PADDING");
        put("Cipher.SM4/CBC/ZEROSPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CBC/ZEROSPADDING");
        put("Cipher.SM4/CBC/ISO7816PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CBC/ISO7816PADDING");
        put("Cipher.SM4/CBC/X923PADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CBC/X923PADDING");

        // CTR mode (stream cipher, no padding needed)
        put("Cipher.SM4/CTR/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CTR/NOPADDING");

        // GCM mode (authenticated encryption)
        put("Cipher.SM4/GCM/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/GCM/NOPADDING");

        // CFB mode (stream cipher)
        put("Cipher.SM4/CFB/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/CFB/NOPADDING");

        // OFB mode (stream cipher)
        put("Cipher.SM4/OFB/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/OFB/NOPADDING");

        // XTS mode
        put("Cipher.SM4/XTS/NOPADDING", "org.openhitls.crypto.jce.HiTls4jProvider$SM4CipherOidImpl SM4/XTS/NOPADDING");

        // Register message digests
        put("MessageDigest.SHA-1", "org.openhitls.crypto.jce.digest.MessageDigest$SHA1");
        put("MessageDigest.SHA-224", "org.openhitls.crypto.jce.digest.MessageDigest$SHA224");
        put("MessageDigest.SHA-256", "org.openhitls.crypto.jce.digest.MessageDigest$SHA256");
        put("MessageDigest.SHA-384", "org.openhitls.crypto.jce.digest.MessageDigest$SHA384");
        put("MessageDigest.SHA-512", "org.openhitls.crypto.jce.digest.MessageDigest$SHA512");
        put("MessageDigest.SHA3-224", "org.openhitls.crypto.jce.digest.MessageDigest$SHA3_224");
        put("MessageDigest.SHA3-256", "org.openhitls.crypto.jce.digest.MessageDigest$SHA3_256");
        put("MessageDigest.SHA3-384", "org.openhitls.crypto.jce.digest.MessageDigest$SHA3_384");
        put("MessageDigest.SHA3-512", "org.openhitls.crypto.jce.digest.MessageDigest$SHA3_512");
        put("MessageDigest.SM3", "org.openhitls.crypto.jce.digest.MessageDigest$SM3");

        // Register algorithm aliases
        put("Alg.Alias.MessageDigest.SHA224", "SHA-224");
        put("Alg.Alias.MessageDigest.SHA256", "SHA-256");
        put("Alg.Alias.MessageDigest.SHA384", "SHA-384");
        put("Alg.Alias.MessageDigest.SHA512", "SHA-512");

        // Register HMAC implementations
        put("Mac.HMACSHA1", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA1");
        put("Mac.HMACSHA224", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA224");
        put("Mac.HMACSHA256", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA256");
        put("Mac.HMACSHA384", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA384");
        put("Mac.HMACSHA512", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA512");
        put("Mac.HMACSHA3-224", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA3_224");
        put("Mac.HMACSHA3-256", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA3_256");
        put("Mac.HMACSHA3-384", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA3_384");
        put("Mac.HMACSHA3-512", "org.openhitls.crypto.jce.mac.HMAC$HMACSHA3_512");
        put("Mac.HMACSM3", "org.openhitls.crypto.jce.mac.HMAC$HMACSM3");

        // Register HMAC algorithm aliases
        put("Alg.Alias.Mac.HMAC-SHA1", "HMACSHA1");
        put("Alg.Alias.Mac.HMAC-SHA224", "HMACSHA224");
        put("Alg.Alias.Mac.HMAC-SHA256", "HMACSHA256");
        put("Alg.Alias.Mac.HMAC-SHA384", "HMACSHA384");
        put("Alg.Alias.Mac.HMAC-SHA512", "HMACSHA512");
        put("Alg.Alias.Mac.HMAC-SHA3-224", "HMACSHA3-224");
        put("Alg.Alias.Mac.HMAC-SHA3-256", "HMACSHA3-256");
        put("Alg.Alias.Mac.HMAC-SHA3-384", "HMACSHA3-384");
        put("Alg.Alias.Mac.HMAC-SHA3-512", "HMACSHA3-512");
        put("Alg.Alias.Mac.HMAC-SM3", "HMACSM3");

        // Register password-based key derivation algorithms
        put("SecretKeyFactory.PBKDF2WithHmacSHA1", PBKDF2SecretKeyFactory.HmacSHA1.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA224", PBKDF2SecretKeyFactory.HmacSHA224.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA256", PBKDF2SecretKeyFactory.HmacSHA256.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA384", PBKDF2SecretKeyFactory.HmacSHA384.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA512", PBKDF2SecretKeyFactory.HmacSHA512.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA3-224", PBKDF2SecretKeyFactory.HmacSHA3_224.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA3-256", PBKDF2SecretKeyFactory.HmacSHA3_256.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA3-384", PBKDF2SecretKeyFactory.HmacSHA3_384.class.getName());
        put("SecretKeyFactory.PBKDF2WithHmacSHA3-512", PBKDF2SecretKeyFactory.HmacSHA3_512.class.getName());

        // Register the standard JCA DRBG name and provider-specific mechanism variants.
        registerSecureRandom("DRBG", DRBG.class);
        registerSecureRandom("HASH-DRBG-SHA-1", DRBG.HashSHA1.class);
        registerSecureRandom("HASH-DRBG-SHA-224", DRBG.HashSHA224.class);
        registerSecureRandom("HASH-DRBG-SHA-256", DRBG.HashSHA256.class);
        registerSecureRandom("HASH-DRBG-SHA-384", DRBG.HashSHA384.class);
        registerSecureRandom("HASH-DRBG-SHA-512", DRBG.HashSHA512.class);
        registerSecureRandom("HASH-DRBG-SM3", DRBG.HashSM3.class);
        registerSecureRandom("CTR-DRBG-AES-128", DRBG.CtrAES128.class);
        registerSecureRandom("CTR-DRBG-AES-192", DRBG.CtrAES192.class);
        registerSecureRandom("CTR-DRBG-AES-256", DRBG.CtrAES256.class);
        registerSecureRandom("CTR-DRBG-SM4", DRBG.CtrSM4.class);
        put("Alg.Alias.SecureRandom.Hash_DRBG", "DRBG");
        put("Alg.Alias.SecureRandom.Hash_DRBG-SHA-1", "HASH-DRBG-SHA-1");
        put("Alg.Alias.SecureRandom.Hash_DRBG-SHA-224", "HASH-DRBG-SHA-224");
        put("Alg.Alias.SecureRandom.Hash_DRBG-SHA-256", "HASH-DRBG-SHA-256");
        put("Alg.Alias.SecureRandom.Hash_DRBG-SHA-384", "HASH-DRBG-SHA-384");
        put("Alg.Alias.SecureRandom.Hash_DRBG-SHA-512", "HASH-DRBG-SHA-512");
        put("Alg.Alias.SecureRandom.Hash_DRBG-SM3", "HASH-DRBG-SM3");
        put("Alg.Alias.SecureRandom.CTR_DRBG-AES-128", "CTR-DRBG-AES-128");
        put("Alg.Alias.SecureRandom.CTR_DRBG-AES-192", "CTR-DRBG-AES-192");
        put("Alg.Alias.SecureRandom.CTR_DRBG-AES-256", "CTR-DRBG-AES-256");
        put("Alg.Alias.SecureRandom.CTR_DRBG-SM4", "CTR-DRBG-SM4");

        // Register SM4 key generator
        put("KeyGenerator.AES", SymmetricCipherKeyGenerator.class.getName());

        // Register ECDSA signature algorithms
        put("Signature.SHA256withECDSA", "org.openhitls.crypto.jce.signer.ECDSASigner$SHA256withECDSA");
        put("Signature.SHA384withECDSA", "org.openhitls.crypto.jce.signer.ECDSASigner$SHA384withECDSA");
        put("Signature.SHA512withECDSA", "org.openhitls.crypto.jce.signer.ECDSASigner$SHA512withECDSA");
        put("Signature.SM3withSM2", "org.openhitls.crypto.jce.signer.ECDSASigner$SM3withSM2");

        // Register supported curves
        put("Alg.Alias.Curve.P-256", "secp256r1");
        put("Alg.Alias.Curve.P-384", "secp384r1");
        put("Alg.Alias.Curve.P-521", "secp521r1");
        put("Alg.Alias.Curve.SM2", "sm2p256v1");

        put("KeyPairGenerator.ML-DSA", "org.openhitls.crypto.jce.key.generator.MLDSAKeyPairGenerator");
        put("AlgorithmParameters.ML-DSA", "org.openhitls.crypto.jce.param.MLDSAParameters");
        put("Signature.SM3withMLDSA", "org.openhitls.crypto.jce.signer.MLDSASigner$SM3withMLDSA");
        put("Signature.SHA256withMLDSA", "org.openhitls.crypto.jce.signer.MLDSASigner$SHA256withMLDSA");
        put("Signature.SHA384withMLDSA", "org.openhitls.crypto.jce.signer.MLDSASigner$SHA384withMLDSA");
        put("Signature.SHA512withMLDSA", "org.openhitls.crypto.jce.signer.MLDSASigner$SHA512withMLDSA");
        put("KeyFactory.ML-DSA", "org.openhitls.crypto.jce.key.factory.MLDSAKeyFactory");

        put("KeyPairGenerator.ML-KEM", "org.openhitls.crypto.jce.key.generator.MLKEMKeyPairGenerator");
        put("AlgorithmParameters.ML-KEM", "org.openhitls.crypto.jce.param.MLKEMParameters");
        put("KeyFactory.ML-KEM", "org.openhitls.crypto.jce.key.factory.MLKEMKeyFactory");
        put("KeyAgreement.ML-KEM", "org.openhitls.crypto.jce.keyagreement.MLKEMKeyAgreement");

        put("KeyPairGenerator.SLH-DSA", "org.openhitls.crypto.jce.key.generator.SLHDSAKeyPairGenerator");
        put("AlgorithmParameters.SLH-DSA", "org.openhitls.crypto.jce.param.SLHDSAParameters");
        put("Signature.SM3withSLHDSA", "org.openhitls.crypto.jce.signer.SLHDSASigner$SM3withSLHDSA");
        put("Signature.SHA256withSLHDSA", "org.openhitls.crypto.jce.signer.SLHDSASigner$SHA256withSLHDSA");
        put("Signature.SHA384withSLHDSA", "org.openhitls.crypto.jce.signer.SLHDSASigner$SHA384withSLHDSA");
        put("Signature.SHA512withSLHDSA", "org.openhitls.crypto.jce.signer.SLHDSASigner$SHA512withSLHDSA");
        put("Signature.SHAKE128withSLHDSA", "org.openhitls.crypto.jce.signer.SLHDSASigner$SHAKE128withSLHDSA");
        put("Signature.SHAKE256withSLHDSA", "org.openhitls.crypto.jce.signer.SLHDSASigner$SHAKE256withSLHDSA");
        put("KeyFactory.SLH-DSA", "org.openhitls.crypto.jce.key.factory.SLHDSAKeyFactory");

        put("KeyPairGenerator.FrodoKEM", "org.openhitls.crypto.jce.key.generator.FrodoKEMKeyPairGenerator");
        put("AlgorithmParameters.FrodoKEM", "org.openhitls.crypto.jce.param.FrodoKEMParameters");
        put("KeyFactory.FrodoKEM", "org.openhitls.crypto.jce.key.factory.FrodoKEMKeyFactory");
        put("KeyAgreement.FrodoKEM", "org.openhitls.crypto.jce.keyagreement.FrodoKEMKeyAgreement");

        put("KeyPairGenerator.Classic-McEliece", "org.openhitls.crypto.jce.key.generator.McElieceKeyPairGenerator");
        put("AlgorithmParameters.Classic-McEliece", "org.openhitls.crypto.jce.param.McElieceParameters");
        put("KeyFactory.Classic-McEliece", "org.openhitls.crypto.jce.key.factory.McElieceKeyFactory");
        put("KeyAgreement.Classic-McEliece", "org.openhitls.crypto.jce.keyagreement.McElieceKeyAgreement");

        put("AlgorithmParameters.LMS", "org.openhitls.crypto.jce.param.LMSParameters");
        put("KeyFactory.LMS", "org.openhitls.crypto.jce.key.factory.LMSKeyFactory");
        put("Signature.LMS", "org.openhitls.crypto.jce.signer.LMSSigner");
        put("Signature.SHA256withLMS", "org.openhitls.crypto.jce.signer.LMSSigner");

        put("AlgorithmParameters.HSS", "org.openhitls.crypto.jce.param.HSSParameters");
        put("KeyFactory.HSS", "org.openhitls.crypto.jce.key.factory.HSSKeyFactory");
        put("Signature.HSS", "org.openhitls.crypto.jce.signer.HSSSigner");
        put("Signature.SHA256withHSS", "org.openhitls.crypto.jce.signer.HSSSigner");

        put("KeyPairGenerator.XMSS", "org.openhitls.crypto.jce.key.generator.XMSSKeyPairGenerator");
        put("AlgorithmParameters.XMSS", "org.openhitls.crypto.jce.param.XMSSParameters");
        put("KeyFactory.XMSS", "org.openhitls.crypto.jce.key.factory.XMSSKeyFactory");
        put("Signature.XMSS", "org.openhitls.crypto.jce.signer.XMSSSigner");

        put("KeyPairGenerator.XMSSMT", "org.openhitls.crypto.jce.key.generator.XMSSMTKeyPairGenerator");
        put("AlgorithmParameters.XMSSMT", "org.openhitls.crypto.jce.param.XMSSMTParameters");
        put("KeyFactory.XMSSMT", "org.openhitls.crypto.jce.key.factory.XMSSMTKeyFactory");
        put("Signature.XMSSMT", "org.openhitls.crypto.jce.signer.XMSSMTSigner");
        put("Alg.Alias.Signature.XMSS^MT", "XMSSMT");
        put("Alg.Alias.KeyPairGenerator.XMSS^MT", "XMSSMT");
        put("Alg.Alias.KeyFactory.XMSS^MT", "XMSSMT");
        put("Alg.Alias.AlgorithmParameters.XMSS^MT", "XMSSMT");
    }

    private void registerSecureRandom(String algorithm, Class<? extends DRBG> implementation) {
        put("SecureRandom." + algorithm, implementation.getName());
        put("SecureRandom." + algorithm + " ThreadSafe", "true");
    }
}
