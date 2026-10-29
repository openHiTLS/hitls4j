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

package org.openhitls.crypto.jce.signer;

import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.*;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Arrays;
import org.openhitls.crypto.jce.key.RSAKeyUtil;
import org.openhitls.crypto.jce.key.RSAPrivateKeyImpl;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import java.security.Security;
import java.security.SignatureException;
import org.openhitls.crypto.core.CryptoNative;
import org.openhitls.crypto.core.asymmetric.RSAImpl;

public class RSATest {
    @BeforeClass
    public static void setUp() {
        Security.addProvider(new HiTls4jProvider());
    }

    @Test
    public void testSha1PssRegistrationInteroperatesWithJdk() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] message = "SHA-1 PSS provider registration".getBytes(StandardCharsets.UTF_8);
        HiTls4jProvider provider = new HiTls4jProvider();
        for (int saltLength : new int[] {0, 20}) {
            Signature hitls = Signature.getInstance("SHA1withRSA/PSS", provider);
            hitls.setParameter(new RSAPadding.PSSParameterSpec("SHA1", "SHA1", saltLength, 1));
            Signature reference = Signature.getInstance("RSASSA-PSS", "SunRsaSign");
            reference.setParameter(new PSSParameterSpec("SHA-1", "MGF1",
                    MGF1ParameterSpec.SHA1, saltLength, 1));

            hitls.initSign(keyPair.getPrivate());
            hitls.update(message);
            byte[] signature = hitls.sign();
            reference.initVerify(keyPair.getPublic());
            reference.update(message);
            assertTrue("JDK must verify hitls4j SHA-1 PSS", reference.verify(signature));

            reference.initSign(keyPair.getPrivate());
            reference.update(message);
            byte[] referenceSignature = reference.sign();
            hitls.initVerify(keyPair.getPublic());
            hitls.update(message);
            assertTrue("hitls4j must verify JDK SHA-1 PSS", hitls.verify(referenceSignature));

            byte[] changedMessage = message.clone();
            changedMessage[0] ^= 1;
            hitls.initVerify(keyPair.getPublic());
            hitls.update(changedMessage);
            assertFalse("Changed message must be rejected", hitls.verify(referenceSignature));
        }
    }

    @Test
    public void testRSAKeyPairGeneration() throws Exception {
        // Initialize the key pair generator
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(2048, new SecureRandom());

        // Generate key pair
        KeyPair keyPair = keyGen.generateKeyPair();
        PublicKey publicKey = keyPair.getPublic();
        PrivateKey privateKey = keyPair.getPrivate();

        // Verify keys are not null
        assertNotNull("Public key should not be null", publicKey);
        assertNotNull("Private key should not be null", privateKey);

        // Test signing and verification
        byte[] data = "Test data for RSA signing".getBytes();

        // Create and initialize signature for signing
        Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
        signer.initSign(privateKey);
        signer.update(data);
        byte[] signature = signer.sign();

        // Verify the signature
        Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.initVerify(publicKey);
        verifier.update(data);
        boolean verified = verifier.verify(signature);

        assertTrue("Signature verification failed", verified);
    }

    @Test
    public void testRSAKeyPairGenerationWithLargePublicExponent() throws Exception {
        BigInteger publicExponent = new BigInteger("1208925819614629174706189");
        assertTrue("Test exponent must be larger than the previous native buffer",
                publicExponent.bitLength() > 64);

        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new RSAKeyGenParameterSpec(2048, publicExponent), new SecureRandom());
        KeyPair keyPair = keyGen.generateKeyPair();

        assertEquals(publicExponent, ((RSAPublicKey) keyPair.getPublic()).getPublicExponent());
        byte[] data = "RSA large public exponent".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", keyPair.getPrivate(), data);
        assertTrue("RSA signature with a large public exponent should verify",
                verify("SHA256withRSA", keyPair.getPublic(), data, signature));
    }

    @Test
    public void testRSAWithDifferentMessageLengths() throws Exception {
        KeyPair keyPair = generateKeyPair();
        String[] testMessages = {
            "",
            "Short message",
            "Medium length message for RSA testing",
            "A longer message that spans multiple blocks to test RSA signing and verification with larger data sizes"
        };

        for (String message : testMessages) {
            byte[] data = message.getBytes(StandardCharsets.UTF_8);
            byte[] signature = sign("SHA256withRSA", keyPair.getPrivate(), data);
            assertTrue("Signature verification failed for message: " + message,
                    verify("SHA256withRSA", keyPair.getPublic(), data, signature));
        }
    }

    @Test
    public void testRSASignatureWithDifferentHashAlgorithms() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "Test data for RSA signing with different hash algorithms".getBytes(StandardCharsets.UTF_8);
        String[] algorithms = {
            "SHA1withRSA",
            "SHA224withRSA",
            "SHA256withRSA",
            "SHA384withRSA",
            "SHA512withRSA",
            "SM3withRSA"
        };

        for (String algorithm : algorithms) {
            byte[] signature = sign(algorithm, keyPair.getPrivate(), data);
            assertTrue("Signature verification failed for algorithm: " + algorithm,
                    verify(algorithm, keyPair.getPublic(), data, signature));
        }
    }

    @Test
    public void testRSARejectsUnsupportedDigestAtConstruction() {
        for (String algorithm : new String[] {null, "SHA-999"}) {
            try {
                new RSASigner(algorithm);
                fail("Expected unsupported RSA digest to be rejected");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("Unsupported RSA digest"));
            }
        }
    }

    @Test
    public void testRSACanonicalizesDigestAliasesForNativeOperations() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "RSA digest alias normalization".getBytes(StandardCharsets.UTF_8);

        RSASigner signer = new RSASigner("sha-256");
        signer.engineInitSign(keyPair.getPrivate());
        signer.engineUpdate(data, 0, data.length);
        byte[] signature = signer.engineSign();

        RSASigner verifier = new RSASigner("sha256");
        verifier.engineInitVerify(keyPair.getPublic());
        verifier.engineUpdate(data, 0, data.length);
        assertTrue("Canonicalized RSA digest aliases should reach native operations",
                verifier.engineVerify(signature));
    }

    @Test
    public void testSHA224WithRSAOidAlias() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "SHA224withRSA OID alias".getBytes(StandardCharsets.UTF_8);
        String sha224WithRsaOid = "1.2.840.113549.1.1.14";

        byte[] signature = sign(sha224WithRsaOid, keyPair.getPrivate(), data);
        assertTrue("SHA224withRSA OID alias should verify",
                verify(sha224WithRsaOid, keyPair.getPublic(), data, signature));
    }

    @Test
    public void testRSARejectsTamperedSignatureAndData() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "Original test data".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", keyPair.getPrivate(), data);

        byte[] tamperedSignature = signature.clone();
        tamperedSignature[0] ^= 0x01;
        assertFalse("Tampered signature should not verify",
                verify("SHA256withRSA", keyPair.getPublic(), data, tamperedSignature));

        byte[] tamperedData = data.clone();
        tamperedData[0] ^= 0x01;
        assertFalse("Signature should not verify with tampered data",
                verify("SHA256withRSA", keyPair.getPublic(), tamperedData, signature));
    }

    @Test
    public void testRSAPSSRejectsTamperedSignatureAndDataWithoutThrowing() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "Original RSA-PSS test data".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA/PSS", keyPair.getPrivate(), data);

        byte[] tamperedSignature = signature.clone();
        tamperedSignature[tamperedSignature.length - 1] ^= 0x01;
        assertFalse("Tampered PSS signature should return false",
                verify("SHA256withRSA/PSS", keyPair.getPublic(), data, tamperedSignature));

        byte[] tamperedData = data.clone();
        tamperedData[0] ^= 0x01;
        assertFalse("PSS signature with tampered data should return false",
                verify("SHA256withRSA/PSS", keyPair.getPublic(), tamperedData, signature));
    }

    @Test
    public void testRSASignatureUpdatesAreAccumulated() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] prefix = "authenticated-prefix:".getBytes(StandardCharsets.UTF_8);
        byte[] suffix = "authenticated-suffix".getBytes(StandardCharsets.UTF_8);
        byte[] message = concat(prefix, suffix);

        String[] algorithms = {"SHA256withRSA", "SHA256withRSA/PSS"};
        for (String algorithm : algorithms) {
            byte[] signature = signInTwoUpdates(algorithm, keyPair.getPrivate(), prefix, suffix);

            assertTrue("Split update signature should verify full message for " + algorithm,
                    verify(algorithm, keyPair.getPublic(), message, signature));
            assertTrue("Split update signature should verify split message for " + algorithm,
                    verifyInTwoUpdatesOrFalse(algorithm, keyPair.getPublic(), prefix, suffix, signature));
        }
    }

    @Test
    public void testRSASignatureDoesNotIgnoreEarlierUpdateBlocks() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] attackerControlledPrefix = "attacker-controlled-prefix:".getBytes(StandardCharsets.UTF_8);
        byte[] signedSuffix = "signed-suffix".getBytes(StandardCharsets.UTF_8);

        String[] algorithms = {"SHA256withRSA", "SHA256withRSA/PSS"};
        for (String algorithm : algorithms) {
            byte[] suffixOnlySignature = sign(algorithm, keyPair.getPrivate(), signedSuffix);

            assertFalse("A suffix-only signature must not verify prefix + suffix for " + algorithm,
                    verifyInTwoUpdatesOrFalse(algorithm, keyPair.getPublic(),
                            attackerControlledPrefix, signedSuffix, suffixOnlySignature));
        }
    }

    @Test
    public void testRSARequiresInitialization() throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
        byte[] data = "data".getBytes(StandardCharsets.UTF_8);

        try {
            signature.update(data);
            fail("Expected SignatureException before init");
        } catch (SignatureException expected) {
            // Expected.
        }

        try {
            signature.sign();
            fail("Expected SignatureException before initSign");
        } catch (SignatureException expected) {
            // Expected.
        }

        try {
            signature.verify(new byte[256]);
            fail("Expected SignatureException before initVerify");
        } catch (SignatureException expected) {
            // Expected.
        }
    }

    @Test
    public void testRSAFailedInitPreservesPreviousState() throws Exception {
        KeyPair rsaKeyPair = generateKeyPair();
        KeyPair ecKeyPair = generateEcKeyPair();
        byte[] data = "RSA state after failed init".getBytes(StandardCharsets.UTF_8);

        Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
        signer.initSign(rsaKeyPair.getPrivate());
        signer.update(data);
        try {
            signer.initVerify(ecKeyPair.getPublic());
            fail("Expected InvalidKeyException for EC public key");
        } catch (InvalidKeyException expected) {
            // Expected.
        }
        byte[] preservedSignature = signer.sign();
        assertTrue("Failed initVerify must leave the previous signing state usable",
                verify("SHA256withRSA", rsaKeyPair.getPublic(), data, preservedSignature));

        byte[] signature = sign("SHA256withRSA", rsaKeyPair.getPrivate(), data);
        Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.initVerify(rsaKeyPair.getPublic());
        verifier.update(data);
        try {
            verifier.initSign(ecKeyPair.getPrivate());
            fail("Expected InvalidKeyException for EC private key");
        } catch (InvalidKeyException expected) {
            // Expected.
        }
        assertTrue("Failed initSign must leave the previous verification state usable",
                verifier.verify(signature));
    }

    @Test
    public void testRSASignerUsesIncrementalDigestForSign() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = repeatedMessage(1024 * 1024);
        RSASigner signer = new RSASigner.SHA256withRSA();

        signer.engineInitSign(keyPair.getPrivate());
        updateInChunks(signer, data, 8191);

        byte[] signature = signer.engineSign();

        assertNotNull(signature);
    }

    @Test
    public void testRSASignerUsesIncrementalDigestForVerify() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = repeatedMessage(1024 * 1024);
        byte[] signature = sign("SHA256withRSA", keyPair.getPrivate(), data);
        RSASigner verifier = new RSASigner.SHA256withRSA();

        verifier.engineInitVerify(keyPair.getPublic());
        updateInChunks(verifier, data, 8191);

        assertTrue(verifier.engineVerify(signature));
    }

    @Test
    public void testRSASignerAndVerifierCanBeReusedWithoutReinitializing() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] first = "first RSA message".getBytes(StandardCharsets.UTF_8);
        byte[] second = "second RSA message".getBytes(StandardCharsets.UTF_8);
        RSASigner signer = new RSASigner.SHA256withRSA();

        signer.engineInitSign(keyPair.getPrivate());
        signer.engineUpdate(first, 0, first.length);
        byte[] firstSignature = signer.engineSign();
        signer.engineUpdate(second, 0, second.length);
        byte[] secondSignature = signer.engineSign();

        assertTrue(verify("SHA256withRSA", keyPair.getPublic(), first, firstSignature));
        assertTrue(verify("SHA256withRSA", keyPair.getPublic(), second, secondSignature));

        RSASigner verifier = new RSASigner.SHA256withRSA();
        verifier.engineInitVerify(keyPair.getPublic());
        verifier.engineUpdate(first, 0, first.length);
        assertTrue(verifier.engineVerify(firstSignature));
        verifier.engineUpdate(second, 0, second.length);
        assertTrue(verifier.engineVerify(secondSignature));
    }

    @Test
    public void testRSAVerifyRejectsNullSignatureAfterDigestUpdate() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "sensitive rsa verification payload before null signature".getBytes(StandardCharsets.UTF_8);
        RSASigner verifier = new RSASigner.SHA256withRSA();

        verifier.engineInitVerify(keyPair.getPublic());
        verifier.engineUpdate(data, 0, data.length);

        try {
            verifier.engineVerify(null);
            fail("Expected null signature to be rejected");
        } catch (SignatureException expected) {
            // expected
        }
    }

    @Test
    public void testRSAReinitResetsIncrementalDigest() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "sensitive rsa payload buffered before reinitialization".getBytes(StandardCharsets.UTF_8);
        RSASigner signer = new RSASigner.SHA256withRSA();

        signer.engineInitSign(keyPair.getPrivate());
        signer.engineUpdate(data, 0, data.length);

        signer.engineInitVerify(keyPair.getPublic());

        byte[] signature = sign("SHA256withRSA", keyPair.getPrivate(), new byte[0]);
        assertTrue("Reinitialization should reset the digest to an empty message",
                signer.engineVerify(signature));
    }

    @Test
    public void testLowLevelRSAImplUsesDedicatedKeySetters() throws Exception {
        byte[] modulus = new byte[] {0x01};
        byte[] privateExponent = new byte[] {0x01};

        try {
            RSAImpl.class.getConstructor(byte[].class, byte[].class);
            fail("Expected exponent-less RSAImpl constructor to be removed");
        } catch (NoSuchMethodException expected) {
            // Expected.
        }

        try (RSAImpl rsa = new RSAImpl()) {
            try {
                rsa.setPublicKey(modulus, null);
                fail("Expected null public exponent to be rejected");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("public key components"));
            }

            try {
                rsa.setPrivateKey(modulus, privateExponent, new byte[0]);
                fail("Expected empty public exponent to be rejected");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("private key components"));
            }
        }
    }

    @Test
    public void testLowLevelRSAImplImportsCompleteCrtKey() throws Exception {
        KeyPair keyPair = generateKeyPair();
        assertTrue(keyPair.getPrivate() instanceof RSAPrivateCrtKey);
        RSAPrivateCrtKey privateKey = (RSAPrivateCrtKey) keyPair.getPrivate();
        byte[][] components = {
            RSAKeyUtil.toUnsignedBytes(privateKey.getModulus()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrivateExponent()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPublicExponent()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrimeP()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrimeQ()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrimeExponentP()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrimeExponentQ()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getCrtCoefficient())
        };
        byte[] data = "RSA CRT import path".getBytes(StandardCharsets.UTF_8);

        byte[] signature;
        try (RSAImpl rsa = new RSAImpl()) {
            rsa.setPrivateKey(components[0], components[1], components[2], components[3],
                    components[4], components[5], components[6], components[7]);
            rsa.setDigestAlgorithm("SHA-256");
            signature = rsa.sign(data);
        } finally {
            for (int i = 1; i < components.length; i++) {
                if (i != 2) {
                    Arrays.fill(components[i], (byte) 0);
                }
            }
        }

        assertTrue("Signature made with imported CRT parameters should verify",
                verify("SHA256withRSA", keyPair.getPublic(), data, signature));
    }

    @Test
    public void testLowLevelRSAImplCalculatesMissingCrtValues() throws Exception {
        KeyPair keyPair = generateKeyPair();
        assertTrue(keyPair.getPrivate() instanceof RSAPrivateCrtKey);
        RSAPrivateCrtKey privateKey = (RSAPrivateCrtKey) keyPair.getPrivate();
        byte[][] components = {
            RSAKeyUtil.toUnsignedBytes(privateKey.getModulus()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrivateExponent()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPublicExponent()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrimeP()),
            RSAKeyUtil.toUnsignedBytes(privateKey.getPrimeQ())
        };
        byte[] data = "RSA calculated CRT values".getBytes(StandardCharsets.UTF_8);

        byte[] signature;
        try (RSAImpl rsa = new RSAImpl()) {
            rsa.setPrivateKey(components[0], components[1], components[2], components[3],
                    components[4], null, null, null);
            rsa.setDigestAlgorithm("SHA-256");
            signature = rsa.sign(data);
        } finally {
            Arrays.fill(components[1], (byte) 0);
            Arrays.fill(components[3], (byte) 0);
            Arrays.fill(components[4], (byte) 0);
        }

        assertTrue("Signature made with calculated CRT values should verify",
                verify("SHA256withRSA", keyPair.getPublic(), data, signature));
    }

    @Test
    public void testRSAImplRejectsPartialCrtValues() {
        byte[] component = new byte[] {0x01};
        try (RSAImpl rsa = new RSAImpl()) {
            try {
                rsa.setPrivateKey(component, component, component, component, component,
                        component, null, null);
                fail("Expected partial CRT values to be rejected");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("all provided or all omitted"));
            }
        }
    }

    @Test
    public void testNativeRSASetPrivateKeyRejectsPartialCrtValues() {
        byte[] component = new byte[] {0x01};
        long ctx = CryptoNative.rsaCreateContext();
        try {
            try {
                CryptoNative.rsaSetPrivateKey(ctx, component, component, component, component,
                        component, component, null, null);
                fail("Expected native rsaSetPrivateKey to reject partial CRT values");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("all provided or all omitted"));
            }
        } finally {
            CryptoNative.rsaFreeContext(ctx);
        }
    }

    @Test
    public void testNativeRSASetPublicKeyRequiresComponents() {
        byte[] modulus = new byte[] {0x01};

        long ctx = CryptoNative.rsaCreateContext();
        try {
            try {
                CryptoNative.rsaSetPublicKey(ctx, modulus, null);
                fail("Expected native rsaSetPublicKey to reject null public exponent");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("public key components"));
            }

            try {
                CryptoNative.rsaSetPublicKey(ctx, new byte[0], modulus);
                fail("Expected native rsaSetPublicKey to reject empty modulus");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("public key components"));
            }
        } finally {
            CryptoNative.rsaFreeContext(ctx);
        }
    }

    @Test
    public void testRSAImplDelegatesKeyReplacementToNativeContext() throws Exception {
        KeyPair publicKeyPair = generateKeyPair();
        KeyPair privateKeyPair = generateKeyPair();
        RSAPublicKey publicKey = (RSAPublicKey) publicKeyPair.getPublic();
        RSAPrivateCrtKey privateKey = (RSAPrivateCrtKey) privateKeyPair.getPrivate();

        byte[] publicModulus = RSAKeyUtil.toUnsignedBytes(publicKey.getModulus());
        byte[] publicExponent = RSAKeyUtil.toUnsignedBytes(publicKey.getPublicExponent());
        byte[] signingModulus = RSAKeyUtil.toUnsignedBytes(privateKey.getModulus());
        byte[] signingPrivateExponent = RSAKeyUtil.toUnsignedBytes(privateKey.getPrivateExponent());
        byte[] signingPublicExponent = RSAKeyUtil.toUnsignedBytes(privateKey.getPublicExponent());
        byte[] plaintext = "RSA native key replacement".getBytes(StandardCharsets.UTF_8);

        try (RSAImpl rsa = new RSAImpl()) {
            rsa.setPublicKey(publicModulus, publicExponent);
            rsa.setPrivateKey(signingModulus, signingPrivateExponent, signingPublicExponent);
            rsa.setDigestAlgorithm("SHA-256");
            assertTrue("The replacement private key must be active in the native context",
                    verify("SHA256withRSA", privateKeyPair.getPublic(), plaintext, rsa.sign(plaintext)));
        } finally {
            Arrays.fill(signingPrivateExponent, (byte) 0);
        }
    }

    @Test
    public void testInitVerifyRejectsPublicKeyWithoutExponent() throws Exception {
        Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);

        try {
            verifier.initVerify(new MissingExponentRSAPublicKey(BigInteger.valueOf(3233)));
            fail("Expected InvalidKeyException for RSA public key without exponent");
        } catch (InvalidKeyException expected) {
            assertTrue("Failure should identify the missing public exponent",
                    expected.getMessage().contains("public exponent"));
        }
    }

    @Test
    public void testRSAKeyFactoryRoundTrip() throws Exception {
        KeyPair keyPair = generateKeyPair();
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);

        PublicKey restoredPublic = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic().getEncoded()));
        PrivateKey restoredPrivate = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyPair.getPrivate().getEncoded()));

        byte[] data = "RSA key factory round trip".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", restoredPrivate, data);
        assertTrue("Restored RSA keys should sign and verify",
                verify("SHA256withRSA", restoredPublic, data, signature));
    }

    @Test
    public void testRSAPrivateKeyDecodesPkcs8WithAttributes() throws Exception {
        KeyPair keyPair = generateKeyPair();
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        byte[] withAttributes = appendEmptyAttributesToPkcs8(keyPair.getPrivate().getEncoded());

        PrivateKey restoredPrivate = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(withAttributes));

        byte[] data = "RSA PKCS#8 attributes".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", restoredPrivate, data);
        assertTrue("RSA private key with PKCS#8 attributes should sign and verify",
                verify("SHA256withRSA", keyPair.getPublic(), data, signature));
    }

    @Test
    public void testRSAKeyFactoryDecodesPemKeys() throws Exception {
        KeyPair keyPair = generateKeyPair();
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);

        PublicKey restoredPublic = keyFactory.generatePublic(new X509EncodedKeySpec(
                toPem("PUBLIC KEY", keyPair.getPublic().getEncoded())));
        PrivateKey restoredPrivate = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(
                toPem("PRIVATE KEY", keyPair.getPrivate().getEncoded())));

        byte[] data = "RSA PEM key factory decode".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", restoredPrivate, data);
        assertTrue("PEM-decoded RSA keys should sign and verify",
                verify("SHA256withRSA", restoredPublic, data, signature));
    }

    @Test
    public void testRSAPrivateCrtKeyEncodingRoundTrip() throws Exception {
        KeyPair keyPair = generateKeyPair();
        assertTrue("Generated RSA private key should expose CRT parameters",
                keyPair.getPrivate() instanceof RSAPrivateCrtKey);

        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        RSAPrivateCrtKey crtKey = (RSAPrivateCrtKey) keyPair.getPrivate();
        RSAPrivateCrtKeySpec crtSpec = keyFactory.getKeySpec(crtKey, RSAPrivateCrtKeySpec.class);
        PrivateKey restoredPrivate = keyFactory.generatePrivate(crtSpec);

        assertNotNull("CRT RSA private key should have PKCS#8 encoding", restoredPrivate.getEncoded());
        PrivateKey reparsedPrivate = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(restoredPrivate.getEncoded()));

        byte[] data = "RSA CRT private key encoding".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", reparsedPrivate, data);
        assertTrue("Reparsed CRT RSA private key should sign and verify",
                verify("SHA256withRSA", keyPair.getPublic(), data, signature));
    }

    @Test
    public void testTranslateNonCrtPrivateKeyPreservesPublicExponent() throws Exception {
        KeyPair keyPair = generateKeyPair();
        RSAPrivateCrtKey privateKey = (RSAPrivateCrtKey) keyPair.getPrivate();
        PrivateKey nonCrtPrivate = new RSAPrivateKeyImpl(privateKey.getModulus(),
                privateKey.getPrivateExponent(), privateKey.getPublicExponent());

        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        Key translated = keyFactory.translateKey(nonCrtPrivate);

        assertTrue("Translated RSA private key should preserve provider key type",
                translated instanceof RSAPrivateKeyImpl);
        assertEquals("Translated RSA private key should preserve public exponent",
                privateKey.getPublicExponent(), ((RSAPrivateKeyImpl) translated).getPublicExponent());
        assertNotNull("Translated RSA private key should remain PKCS#8 encodable",
                ((PrivateKey) translated).getEncoded());

        byte[] data = "RSA translated non-CRT private key".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", (PrivateKey) translated, data);
        assertTrue("Translated non-CRT RSA private key should sign with preserved public exponent",
                verify("SHA256withRSA", keyPair.getPublic(), data, signature));
    }

    @Test
    public void testNonCrtPrivateKeyWithPublicExponentEncodingRoundTrip() throws Exception {
        KeyPair keyPair = generateKeyPair();
        RSAPrivateCrtKey privateKey = (RSAPrivateCrtKey) keyPair.getPrivate();
        PrivateKey nonCrtPrivate = new RSAPrivateKeyImpl(privateKey.getModulus(),
                privateKey.getPrivateExponent(), privateKey.getPublicExponent());
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);

        byte[] encoded = nonCrtPrivate.getEncoded();
        assertNotNull("Non-CRT RSA private key with public exponent should be PKCS#8 encodable", encoded);

        PrivateKey reparsedPrivate = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
        assertFalse("Reparsed no-CRT RSA private key should not expose CRT parameters",
                reparsedPrivate instanceof RSAPrivateCrtKey);
        assertTrue("Reparsed no-CRT RSA private key should preserve provider key type",
                reparsedPrivate instanceof RSAPrivateKeyImpl);
        assertEquals("Reparsed no-CRT RSA private key should preserve public exponent",
                privateKey.getPublicExponent(), ((RSAPrivateKeyImpl) reparsedPrivate).getPublicExponent());

        byte[] data = "RSA no-CRT private key encoding".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", reparsedPrivate, data);
        assertTrue("Reparsed no-CRT RSA private key should sign and verify",
                verify("SHA256withRSA", keyPair.getPublic(), data, signature));
    }

    @Test
    public void testMinimalRSAPrivateKeyDoesNotGuessPublicExponent() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new RSAKeyGenParameterSpec(1024, BigInteger.valueOf(3)), new SecureRandom());
        KeyPair keyPair = keyGen.generateKeyPair();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);

        PrivateKey minimalPrivate = keyFactory.generatePrivate(
                new RSAPrivateKeySpec(privateKey.getModulus(), privateKey.getPrivateExponent()));

        assertTrue("Minimal RSA private key should preserve an unknown public exponent",
                minimalPrivate instanceof RSAPrivateKeyImpl);
        assertNull("Minimal RSA private key should not default public exponent to 65537",
                ((RSAPrivateKeyImpl) minimalPrivate).getPublicExponent());
        assertNull("RSA private key without public exponent should not advertise PKCS#8 format",
                minimalPrivate.getFormat());
        assertNull("RSA private key without public exponent should not provide PKCS#8 encoding",
                minimalPrivate.getEncoded());
    }

    @Test
    public void testMinimalRSAPrivateKeySigningRejectedAtInit() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new RSAKeyGenParameterSpec(1024, BigInteger.valueOf(3)), new SecureRandom());
        KeyPair keyPair = keyGen.generateKeyPair();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);

        PrivateKey minimalPrivate = keyFactory.generatePrivate(
                new RSAPrivateKeySpec(privateKey.getModulus(), privateKey.getPrivateExponent()));
        Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);

        try {
            signer.initSign(minimalPrivate);
            fail("Expected RSA signing init to reject private key without public exponent");
        } catch (InvalidKeyException expected) {
            assertTrue("Failure should identify the missing public exponent",
                    expected.getMessage().contains("public exponent"));
        }
    }

    @Test
    public void testInvalidRsaPublicKeySemanticValidationComesFromOpenHiTLS() throws Exception {
        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        PublicKey invalidPublic = keyFactory.generatePublic(
                new RSAPublicKeySpec(BigInteger.valueOf(3233), BigInteger.valueOf(2)));

        try {
            invalidPublic.getEncoded();
            fail("Expected OpenHiTLS to reject RSA public key encoding with an even public exponent");
        } catch (IllegalStateException expected) {
            assertTrue("Encoding failure should preserve the native OpenHiTLS error",
                    expected.getCause() instanceof IllegalStateException);
            assertTrue("Encoding failure should come from the native RSA public key setup",
                    expected.getCause().getMessage().contains("Failed to set RSA public key"));
        }
    }

    @Test
    public void testJdkMinimalRSAPrivateKeyImportRejectsMissingPublicExponent() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(new RSAKeyGenParameterSpec(1024, BigInteger.valueOf(3)), new SecureRandom());
        KeyPair keyPair = keyGen.generateKeyPair();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        assertEquals(BigInteger.valueOf(3), publicKey.getPublicExponent());

        KeyFactory jdkKeyFactory = KeyFactory.getInstance("RSA");
        PrivateKey minimalPrivate = jdkKeyFactory.generatePrivate(
                new RSAPrivateKeySpec(privateKey.getModulus(), privateKey.getPrivateExponent()));
        assertFalse("JDK minimal RSA private key should not expose CRT parameters",
                minimalPrivate instanceof RSAPrivateCrtKey);
        assertNotNull("JDK minimal RSA private key should provide PKCS#8 input for import",
                minimalPrivate.getEncoded());

        KeyFactory hitlsKeyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        try {
            hitlsKeyFactory.generatePrivate(new PKCS8EncodedKeySpec(minimalPrivate.getEncoded()));
            fail("Expected exponent-less PKCS#8 RSA private key import to fail");
        } catch (java.security.spec.InvalidKeySpecException expected) {
            assertTrue("Failure should come from RSA private key decoding",
                    expected.getMessage().contains("Invalid PKCS#8 RSA private key"));
        }
    }

    @Test
    public void testRSASignatureWithNonDefaultPublicExponentAfterImport() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new RSAKeyGenParameterSpec(1024, BigInteger.valueOf(3)), new SecureRandom());
        KeyPair keyPair = keyGen.generateKeyPair();

        KeyFactory keyFactory = KeyFactory.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        PublicKey restoredPublic = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic().getEncoded()));
        PrivateKey restoredPrivate = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyPair.getPrivate().getEncoded()));

        byte[] data = "RSA non-default public exponent".getBytes(StandardCharsets.UTF_8);
        byte[] signature = sign("SHA256withRSA", restoredPrivate, data);

        assertTrue("Imported non-65537 RSA key should verify with its real public exponent",
                verify("SHA256withRSA", restoredPublic, data, signature));
    }

    // @Test
    // public void testRSAWithDifferentMessageLengths() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();

    //     // Test messages of different lengths
    //     String[] testMessages = {
    //         "", // Empty message
    //         "Short message",
    //         "Medium length message for RSA testing",
    //         "A longer message that spans multiple blocks to test RSA signing and verification with larger data sizes"
    //     };

    //     for (String message : testMessages) {
    //         byte[] data = message.getBytes();

    //         // Sign
    //         Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //         signer.initSign(keyPair.getPrivate());
    //         signer.update(data);
    //         byte[] signature = signer.sign();

    //         // Verify
    //         Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //         verifier.initVerify(keyPair.getPublic());
    //         verifier.update(data);
    //         boolean verified = verifier.verify(signature);

    //         assertTrue("Signature verification failed for message: " + message, verified);
    //     }
    // }

    // @Test
    // public void testRSASignatureConsistency() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();
    //     byte[] data = "Test data for RSA signature consistency".getBytes();

    //     // Sign the same data multiple times
    //     Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //     signer.initSign(keyPair.getPrivate());

    //     // Sign multiple times and verify each signature
    //     for (int i = 0; i < 5; i++) {
    //         signer.update(data);
    //         byte[] signature = signer.sign();

    //         Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //         verifier.initVerify(keyPair.getPublic());
    //         verifier.update(data);
    //         boolean verified = verifier.verify(signature);

    //         assertTrue("Signature verification failed on iteration " + i, verified);
    //     }
    // }

    // @Test
    // public void testRSAWithDifferentKeySizes() throws Exception {
    //     int[] keySizes = {1024, 2048, 3072, 4096};
    //     for (int keySize : keySizes) {
    //         // Initialize the key pair generator
    //         KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //         keyGen.initialize(keySize, new SecureRandom());

    //         // Generate key pair
    //         KeyPair keyPair = keyGen.generateKeyPair();
    //         RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
    //         RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();

    //         // Verify key size
    //         assertEquals("Generated key size does not match requested size",
    //                     keySize, publicKey.getModulus().bitLength());

    //         // Test signing and verification
    //         byte[] data = "Test data for RSA with different key sizes".getBytes();
        
    //         // Sign
    //         Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //         signer.initSign(privateKey);
    //         signer.update(data);
    //         byte[] signature = signer.sign();

    //         // Verify
    //         Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //         verifier.initVerify(publicKey);
    //             verifier.update(data);
    //             boolean verified = verifier.verify(signature);
    //             assertTrue("Signature verification failed for key size: " + keySize, verified);
    //     }
    // }

    // @Test
    // public void testRSAInvalidSignature() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();
    //     byte[] data = "Test data for RSA invalid signature".getBytes();

    //     // Sign the data
    //     Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //     signer.initSign(keyPair.getPrivate());
    //     signer.update(data);
    //     byte[] signature = signer.sign();

    //     // Modify the signature
    //     signature[0] ^= 0xFF; // Flip bits in the first byte

    //     // Verify the modified signature
    //     Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //     verifier.initVerify(keyPair.getPublic());
    //     verifier.update(data);
    //     boolean verified = verifier.verify(signature);

    //     assertFalse("Modified signature should not verify", verified);
    // }

    // @Test
    // public void testRSASignatureWithDifferentData() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();

    //     // Sign original data
    //     byte[] originalData = "Original test data".getBytes();
    //     Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //     signer.initSign(keyPair.getPrivate());
    //     signer.update(originalData);
    //     byte[] signature = signer.sign();

    //     // Try to verify with different data
    //     byte[] differentData = "Different test data".getBytes();
    //     Signature verifier = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //     verifier.initVerify(keyPair.getPublic());
    //     verifier.update(differentData);
    //     boolean verified = verifier.verify(signature);

    //     assertFalse("Signature should not verify with different data", verified);
    // }

    // @Test
    // public void testRSASignatureWithDifferentHashAlgorithms() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();
    //     byte[] data = "Test data for RSA signing with different hash algorithms".getBytes();

    //     // Test different hash algorithms
    //     String[] hashAlgorithms = {
    //         "SHA224withRSA",
    //         "SHA256withRSA",
    //         "SHA384withRSA",
    //         "SHA512withRSA",
    //         "SM3withRSA"
    //     };

    //     for (String algorithm : hashAlgorithms) {
    //         // Create and initialize signature for signing
    //         Signature signer = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
    //         signer.initSign(keyPair.getPrivate());
    //         signer.update(data);
    //         byte[] signature = signer.sign();

    //         // Verify the signature
    //         Signature verifier = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
    //         verifier.initVerify(keyPair.getPublic());
    //         verifier.update(data);
    //         boolean verified = verifier.verify(signature);

    //         assertTrue("Signature verification failed for algorithm: " + algorithm, verified);
    //     }
    // }

    // @Test
    // public void testRSASignatureWithDifferentHashAlgorithmsAndMessageLengths() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();

    //     // Test messages of different lengths
    //     String[] testMessages = {
    //         "", // Empty message
    //         "Short message",
    //         "Medium length message for RSA testing",
    //         "A longer message that spans multiple blocks to test RSA signing and verification with larger data sizes"
    //     };

    //     String[] hashAlgorithms = {
    //         "SHA224withRSA",
    //         "SHA256withRSA",
    //         "SHA384withRSA",
    //         "SHA512withRSA",
    //         "SM3withRSA"
    //     };

    //     for (String algorithm : hashAlgorithms) {
    //         for (String message : testMessages) {
    //             byte[] data = message.getBytes();

    //             // Sign
    //             Signature signer = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
    //             signer.initSign(keyPair.getPrivate());
    //             signer.update(data);
    //             byte[] signature = signer.sign();

    //             // Verify
    //             Signature verifier = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
    //             verifier.initVerify(keyPair.getPublic());
    //             verifier.update(data);
    //             boolean verified = verifier.verify(signature);

    //             assertTrue(String.format("Signature verification failed for algorithm: %s, message: %s", 
    //                 algorithm, message.isEmpty() ? "empty" : message), verified);
    //         }
    //     }
    // }

    // @Test
    // public void testRSASignatureVerificationWithWrongAlgorithm() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();
    //     byte[] data = "Test data for RSA signing with different hash algorithms".getBytes();

    //     // Sign with SHA256
    //     Signature signer = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
    //     signer.initSign(keyPair.getPrivate());
    //     signer.update(data);
    //     byte[] signature = signer.sign();

    //     // Try to verify with different algorithms
    //     String[] otherAlgorithms = {
    //         "SHA224withRSA",
    //         "SHA384withRSA",
    //         "SHA512withRSA",
    //         "SM3withRSA"
    //     };

    //     for (String algorithm : otherAlgorithms) {
    //         Signature verifier = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
    //         verifier.initVerify(keyPair.getPublic());
    //         verifier.update(data);
    //         boolean verified = verifier.verify(signature);

    //         assertFalse("Signature should not verify with wrong algorithm: " + algorithm, verified);
    //     }
    // }

    @Test
    public void testRSAPSSSignature() throws Exception {
        // Initialize the key pair generator
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(2048, new SecureRandom());

        // Generate key pair
        KeyPair keyPair = keyGen.generateKeyPair();
        byte[] data = "Test data for RSA PSS signing".getBytes();

        // Test different hash algorithms with PSS
        String[] hashAlgorithms = {
            "SHA224withRSA/PSS",
            "SHA256withRSA/PSS",
            "SHA384withRSA/PSS",
            "SHA512withRSA/PSS"
        };

        for (String algorithm : hashAlgorithms) {
            // Sign with PSS
            Signature signer = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
            signer.initSign(keyPair.getPrivate());
            signer.update(data);
            byte[] signature = signer.sign();

            // Verify the PSS signature
            Signature verifier = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
            verifier.initVerify(keyPair.getPublic());
            verifier.update(data);
            boolean verified = verifier.verify(signature);

            assertTrue("PSS signature verification failed for algorithm: " + algorithm, verified);
        }
    }

    @Test
    public void testUnsupportedSM3RSAPSSIsNotRegistered() throws Exception {
        try {
            Signature.getInstance("SM3withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
            fail("SM3withRSA/PSS should not be registered because native PSS parameters reject SM3");
        } catch (NoSuchAlgorithmException expected) {
            // Expected.
        }
    }

    @Test
    public void testRSAPSSDoesNotUsePKCS1Padding() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "RSA PSS must not fall back to PKCS#1 v1.5".getBytes(StandardCharsets.UTF_8);

        byte[] pssSignature = sign("SHA256withRSA/PSS", keyPair.getPrivate(), data);
        assertTrue("PSS signature should verify with PSS",
                verify("SHA256withRSA/PSS", keyPair.getPublic(), data, pssSignature));
        assertFalse("PSS signature should not verify with PKCS#1 padding",
                verifyOrFalse("SHA256withRSA", keyPair.getPublic(), data, pssSignature));

        byte[] pkcs1Signature = sign("SHA256withRSA", keyPair.getPrivate(), data);
        assertTrue("PKCS#1 signature should verify with PKCS#1 padding",
                verify("SHA256withRSA", keyPair.getPublic(), data, pkcs1Signature));
        assertFalse("PKCS#1 signature should not verify with PSS",
                verifyOrFalse("SHA256withRSA/PSS", keyPair.getPublic(), data, pkcs1Signature));
    }

    @Test
    public void testRSAPSSSignatureWithCustomParameters() throws Exception {
        // Initialize the key pair generator
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(2048, new SecureRandom());

        // Generate key pair
        KeyPair keyPair = keyGen.generateKeyPair();
        byte[] data = "Test data for RSA PSS signing with custom parameters".getBytes();

        // Test different PSS parameter combinations
        String[] hashAlgorithms = {"SHA256", "SHA384", "SHA512"};
        int[] saltLengths = {32}; // Fixed salt length to match test suite

        for (String hashAlg : hashAlgorithms) {
            for (int saltLen : saltLengths) {
                // Create PSS parameter spec with custom values
                RSAPadding.PSSParameterSpec pssParams = new RSAPadding.PSSParameterSpec(
                    hashAlg,    // Hash algorithm
                    hashAlg,    // MGF1 hash algorithm
                    saltLen,    // Salt length
                    1           // Trailer field
                );

                // Sign with PSS using custom parameters
                Signature signer = Signature.getInstance(hashAlg + "withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
                signer.setParameter(pssParams);
                signer.initSign(keyPair.getPrivate());
                signer.update(data);
                byte[] signature = signer.sign();
                // Verify with same parameters
                Signature verifier = Signature.getInstance(hashAlg + "withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
                verifier.setParameter(pssParams);
                verifier.initVerify(keyPair.getPublic());
                verifier.update(data);
                boolean verified = verifier.verify(signature);

                assertTrue(String.format("PSS signature verification failed for hash: %s, salt length: %d",
                    hashAlg, saltLen), verified);
            }
        }
    }

    @Test
    public void testFixedRSAPSSRejectsMismatchedHashAlgorithm() throws Exception {
        String[][] mismatchedParameters = {
            {"SHA224withRSA/PSS", "SHA256", "SHA224"},
            {"SHA256withRSA/PSS", "SHA512", "SHA256"},
            {"SHA256withRSA/PSS", "SHA-512", "SHA256"},
            {"SHA384withRSA/PSS", "SHA256", "SHA384"},
            {"SHA512withRSA/PSS", "SHA256", "SHA512"}
        };

        for (String[] testCase : mismatchedParameters) {
            Signature signature = Signature.getInstance(testCase[0], HiTls4jProvider.PROVIDER_NAME);
            try {
                signature.setParameter(new RSAPadding.PSSParameterSpec(
                        testCase[1], testCase[2], -1, 1));
                fail("Expected mismatched PSS hash to be rejected for " + testCase[0]);
            } catch (InvalidParameterException expected) {
                assertTrue(expected.getMessage().contains("does not match"));
            }
        }
    }

    @Test
    public void testFixedRSAPSSAcceptsMatchingHashAliasAndCustomMGF1() throws Exception {
        KeyPair keyPair = generateKeyPair();
        byte[] data = "RSA-PSS matching hash parameter".getBytes(StandardCharsets.UTF_8);
        RSAPadding.PSSParameterSpec params = new RSAPadding.PSSParameterSpec(
                "SHA-256", "SHA512", 32, 1);

        Signature signer = Signature.getInstance("SHA256withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
        signer.setParameter(params);
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance("SHA256withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
        verifier.setParameter(params);
        verifier.initVerify(keyPair.getPublic());
        verifier.update(data);

        assertTrue("Matching PSS hash alias and custom MGF1 should remain supported",
                verifier.verify(signature));
    }

    @Test
    public void testRSAPSSSignatureWithDifferentMessageLengths() throws Exception {
        // Initialize the key pair generator
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(2048, new SecureRandom());

        // Generate key pair
        KeyPair keyPair = keyGen.generateKeyPair();

        // Test messages of different lengths
        String[] testMessages = {
            "", // Empty message
            "Short message",
            "Medium length message for RSA PSS testing",
            "A longer message that spans multiple blocks to test RSA PSS signing and verification with larger data sizes"
        };

        // Use SHA256 with PSS and custom parameters
        RSAPadding.PSSParameterSpec pssParams = new RSAPadding.PSSParameterSpec(
            "SHA256",  // Hash algorithm
            "SHA256",  // MGF1 hash algorithm
            32,        // Salt length
            1          // Trailer field
        );

        for (String message : testMessages) {
            byte[] data = message.getBytes();

            // Sign
            Signature signer = Signature.getInstance("SHA256withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
            signer.setParameter(pssParams);
            signer.initSign(keyPair.getPrivate());
            signer.update(data);
            byte[] signature = signer.sign();

            // Verify
            Signature verifier = Signature.getInstance("SHA256withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
            verifier.setParameter(pssParams);
            verifier.initVerify(keyPair.getPublic());
            verifier.update(data);
            boolean verified = verifier.verify(signature);

            assertTrue("PSS signature verification failed for message: " + 
                (message.isEmpty() ? "empty" : message), verified);
        }
    }

    // @Test
    // public void testRSAPSSSignatureWithInvalidParameters() throws Exception {
    //     // Initialize the key pair generator
    //     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
    //     keyGen.initialize(2048, new SecureRandom());

    //     // Generate key pair
    //     KeyPair keyPair = keyGen.generateKeyPair();
    //     byte[] data = "Test data for RSA PSS signing".getBytes();

    //     // Test with invalid salt length (too large for key size)
    //     RSAPadding.PSSParameterSpec invalidSaltParams = new RSAPadding.PSSParameterSpec(
    //         "SHA256",  // Hash algorithm
    //         "SHA256",  // MGF1 hash algorithm
    //         300,       // Invalid salt length (too large)
    //         1          // Trailer field
    //     );

    //     Signature signer = Signature.getInstance("SHA256withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
    //     signer.setParameter(invalidSaltParams);
    //     signer.initSign(keyPair.getPrivate());
    //     signer.update(data);

    //     try {
    //         signer.sign();
    //         fail("Should throw SignatureException for invalid salt length");
    //     } catch (SignatureException e) {
    //         // Expected exception
    //     }

    //     // Test with mismatched hash algorithms
    //     RSAPadding.PSSParameterSpec mismatchedParams = new RSAPadding.PSSParameterSpec(
    //         "SHA256",  // Hash algorithm
    //         "SHA512",  // Different MGF1 hash algorithm
    //         32,        // Salt length
    //         1          // Trailer field
    //     );

    //     // Sign with one set of parameters
    //     signer = Signature.getInstance("SHA256withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
    //     signer.setParameter(new RSAPadding.PSSParameterSpec(
    //         "SHA256",  // Hash algorithm
    //         "SHA256",  // MGF1 hash algorithm
    //         32,        // Salt length
    //         1          // Trailer field
    //     ));
    //     signer.initSign(keyPair.getPrivate());
    //     signer.update(data);
    //     byte[] signature = signer.sign();

    //     // Try to verify with different parameters
    //     Signature verifier = Signature.getInstance("SHA256withRSA/PSS", HiTls4jProvider.PROVIDER_NAME);
    //     verifier.setParameter(mismatchedParams);
    //     verifier.initVerify(keyPair.getPublic());
    //     verifier.update(data);
    //     boolean verified = verifier.verify(signature);

    //     assertFalse("Signature should not verify with mismatched parameters", verified);
    // }

    private static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(2048, new SecureRandom());
        return keyGen.generateKeyPair();
    }

    private static KeyPair generateEcKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(256, new SecureRandom());
        return keyGen.generateKeyPair();
    }

    private static byte[] sign(String algorithm, PrivateKey privateKey, byte[] data) throws Exception {
        Signature signer = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
        signer.initSign(privateKey);
        signer.update(data);
        return signer.sign();
    }

    private static byte[] signInTwoUpdates(String algorithm, PrivateKey privateKey, byte[] first, byte[] second)
            throws Exception {
        Signature signer = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
        signer.initSign(privateKey);
        signer.update(first);
        signer.update(second);
        return signer.sign();
    }

    private static boolean verify(String algorithm, PublicKey publicKey, byte[] data, byte[] signature) throws Exception {
        Signature verifier = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
        verifier.initVerify(publicKey);
        verifier.update(data);
        return verifier.verify(signature);
    }

    private static boolean verifyInTwoUpdatesOrFalse(String algorithm, PublicKey publicKey, byte[] first,
            byte[] second, byte[] signature) throws Exception {
        try {
            Signature verifier = Signature.getInstance(algorithm, HiTls4jProvider.PROVIDER_NAME);
            verifier.initVerify(publicKey);
            verifier.update(first);
            verifier.update(second);
            return verifier.verify(signature);
        } catch (SignatureException expected) {
            return false;
        }
    }

    private static boolean verifyOrFalse(String algorithm, PublicKey publicKey, byte[] data, byte[] signature)
            throws Exception {
        try {
            return verify(algorithm, publicKey, data, signature);
        } catch (SignatureException expected) {
            return false;
        }
    }

    private static byte[] repeatedMessage(int length) {
        byte[] data = new byte[length];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i & 0xff);
        }
        return data;
    }

    private static void updateInChunks(Signature signature, byte[] data, int chunkSize) throws SignatureException {
        for (int offset = 0; offset < data.length; offset += chunkSize) {
            int length = Math.min(chunkSize, data.length - offset);
            signature.update(data, offset, length);
        }
    }

    private static void updateInChunks(RSASigner signer, byte[] data, int chunkSize) throws SignatureException {
        for (int offset = 0; offset < data.length; offset += chunkSize) {
            int length = Math.min(chunkSize, data.length - offset);
            signer.engineUpdate(data, offset, length);
        }
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] result = new byte[first.length + second.length];
        System.arraycopy(first, 0, result, 0, first.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }

    private static byte[] toPem(String type, byte[] der) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
        return ("-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n")
                .getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] appendEmptyAttributesToPkcs8(byte[] pkcs8) {
        if (pkcs8.length < 2 || pkcs8[0] != 0x30) {
            throw new IllegalArgumentException("Expected DER SEQUENCE");
        }
        int[] lengthInfo = readDerLength(pkcs8, 1);
        int lengthOffset = lengthInfo[0];
        int lengthBytes = lengthInfo[1];
        int contentLength = lengthInfo[2];
        int contentOffset = lengthOffset + lengthBytes;
        if (contentOffset + contentLength != pkcs8.length) {
            throw new IllegalArgumentException("Invalid DER SEQUENCE length");
        }

        byte[] attributes = {(byte) 0xa0, 0x00};
        byte[] newLength = encodeDerLength(contentLength + attributes.length);
        byte[] result = new byte[1 + newLength.length + contentLength + attributes.length];
        result[0] = 0x30;
        System.arraycopy(newLength, 0, result, 1, newLength.length);
        System.arraycopy(pkcs8, contentOffset, result, 1 + newLength.length, contentLength);
        System.arraycopy(attributes, 0, result, 1 + newLength.length + contentLength, attributes.length);
        return result;
    }

    private static int[] readDerLength(byte[] der, int offset) {
        int first = der[offset] & 0xff;
        if ((first & 0x80) == 0) {
            return new int[] {offset, 1, first};
        }
        int lengthBytes = first & 0x7f;
        if (lengthBytes == 0 || lengthBytes > 4 || offset + lengthBytes >= der.length) {
            throw new IllegalArgumentException("Invalid DER length");
        }
        int length = 0;
        for (int i = 0; i < lengthBytes; i++) {
            length = (length << 8) | (der[offset + 1 + i] & 0xff);
        }
        return new int[] {offset, 1 + lengthBytes, length};
    }

    private static byte[] encodeDerLength(int length) {
        if (length < 0x80) {
            return new byte[] {(byte) length};
        }
        int bytes = 0;
        for (int value = length; value > 0; value >>= 8) {
            bytes++;
        }
        byte[] result = new byte[1 + bytes];
        result[0] = (byte) (0x80 | bytes);
        for (int i = bytes; i > 0; i--) {
            result[i] = (byte) (length & 0xff);
            length >>= 8;
        }
        return result;
    }

    private static final class MissingExponentRSAPublicKey implements RSAPublicKey {
        private static final long serialVersionUID = 1L;

        private final BigInteger modulus;

        private MissingExponentRSAPublicKey(BigInteger modulus) {
            this.modulus = modulus;
        }

        @Override
        public BigInteger getModulus() {
            return modulus;
        }

        @Override
        public BigInteger getPublicExponent() {
            return null;
        }

        @Override
        public String getAlgorithm() {
            return "RSA";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }
}
