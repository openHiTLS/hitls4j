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

package org.openhitls.crypto.jce.pqc;

import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.core.CryptoConstants;
import org.openhitls.crypto.core.pqc.SLHDSAImpl;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.spec.SLHDSAParameterSpec;
import org.openhitls.crypto.jce.spec.SLHDSAPrivateKeySpec;
import org.openhitls.crypto.jce.spec.SLHDSAPublicKeySpec;
import org.openhitls.crypto.jce.spec.SLHDSASignatureParameterSpec;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.fail;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.ECGenParameterSpec;
import java.nio.charset.StandardCharsets;

import org.junit.Test;

public class SLHDSATest extends BaseTest {

    private static final String[] SUPPORTED_PARAMETERSETS = {
        "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"
    };
    
    @Test
    public void testKeyGeneration() throws Exception {
        for (String parameterSet : SUPPORTED_PARAMETERSETS) {
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
            keyGen.initialize(new SLHDSAParameterSpec(parameterSet));
            KeyPair keyPair = keyGen.generateKeyPair();
            PublicKey publicKey = keyPair.getPublic();
            PrivateKey privateKey = keyPair.getPrivate();
            assertNotNull(publicKey);
            assertNotNull(privateKey);

            KeyFactory keyFactory = KeyFactory.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
            SLHDSAPublicKeySpec publicKeySpec = keyFactory.getKeySpec(publicKey, SLHDSAPublicKeySpec.class);
            SLHDSAPrivateKeySpec privateKeySpec = keyFactory.getKeySpec(privateKey, SLHDSAPrivateKeySpec.class);
            assertNotNull(publicKeySpec);
            assertNotNull(privateKeySpec);
        }
    }

    @Test
    public void testSignatureGeneration() throws Exception {
        for (String parameterSet : SUPPORTED_PARAMETERSETS) {
            // generate key pair
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
            keyGen.initialize(new SLHDSAParameterSpec(parameterSet));
            KeyPair keyPair = keyGen.generateKeyPair();

            // sign data
            byte[] data = "Hello, World!".getBytes();
            Signature signer = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
            signer.initSign(keyPair.getPrivate());
            signer.update(data);
            byte[] signature = signer.sign();
            
            // verify signature
            Signature verifier = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
            verifier.initVerify(keyPair.getPublic());
            verifier.update(data);
            boolean result = verifier.verify(signature);
            assertTrue(result);

            // verify signature with modified data
            data[0] ^= 0x01;
            verifier.update(data);
            result = verifier.verify(signature);
            assertFalse(result);
        }
    }

    @Test
    public void testShake128ParameterSetsAreDistinctFromSha2() throws Exception {
        assertParameterSetsAreDistinct("SLH-DSA-SHAKE-128s", "SLH-DSA-SHA2-128s");
        assertParameterSetsAreDistinct("SLH-DSA-SHAKE-128f", "SLH-DSA-SHA2-128f");
    }

    private static void assertParameterSetsAreDistinct(String signingParameterSet, String verificationParameterSet)
            throws Exception {
        KeyPair signingKeyPair = generateKeyPair(signingParameterSet);
        byte[] data = "SLH-DSA parameter-set separation".getBytes(StandardCharsets.UTF_8);
        byte[] signature = signMessage(signingKeyPair.getPrivate(), data);

        KeyFactory keyFactory = KeyFactory.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
        PublicKey verificationKey = keyFactory.generatePublic(new SLHDSAPublicKeySpec(
                signingKeyPair.getPublic().getEncoded(), new SLHDSAParameterSpec(verificationParameterSet)));

        assertFalse(signingParameterSet + " signatures must not verify as " + verificationParameterSet,
                verifyMessage(verificationKey, data, signature));
    }

    @Test
    public void testSignResetsBufferForReuse() throws Exception {
        KeyPair keyPair = generateKeyPair("SLH-DSA-SHA2-128s");
        byte[] previous = "previous-message".getBytes(StandardCharsets.UTF_8);
        byte[] current = "current-message".getBytes(StandardCharsets.UTF_8);
        byte[] combined = concat(previous, current);

        Signature reusedSigner = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        reusedSigner.initSign(keyPair.getPrivate());
        reusedSigner.update(previous);
        byte[] previousSignature = reusedSigner.sign();
        reusedSigner.update(current);
        byte[] currentSignature = reusedSigner.sign();

        assertTrue(verifyMessage(keyPair.getPublic(), previous, previousSignature));
        assertTrue("Reused signer should sign only the new message",
                verifyMessage(keyPair.getPublic(), current, currentSignature));
        assertFalse("Reused signer must not sign previous || current",
                verifyMessage(keyPair.getPublic(), combined, currentSignature));
    }

    @Test
    public void testVerifyResetsBufferForReuse() throws Exception {
        KeyPair keyPair = generateKeyPair("SLH-DSA-SHA2-128s");
        byte[] previous = "previous-message".getBytes(StandardCharsets.UTF_8);
        byte[] current = "current-message".getBytes(StandardCharsets.UTF_8);
        byte[] combined = concat(previous, current);

        byte[] previousSignature = signMessage(keyPair.getPrivate(), previous);
        byte[] currentSignature = signMessage(keyPair.getPrivate(), current);
        byte[] combinedSignature = signMessage(keyPair.getPrivate(), combined);

        assertFalse(verifyMessage(keyPair.getPublic(), current, combinedSignature));

        Signature reusedVerifier = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        reusedVerifier.initVerify(keyPair.getPublic());
        reusedVerifier.update(previous);
        assertTrue(reusedVerifier.verify(previousSignature));

        reusedVerifier.update(current);
        assertFalse("Reused verifier must not verify previous || current",
                reusedVerifier.verify(combinedSignature));

        reusedVerifier.update(current);
        assertTrue("Reused verifier should verify only the new message",
                reusedVerifier.verify(currentSignature));
    }

    @Test
    public void testSignatureVerification() throws Exception {
        for (String parameterSet : SUPPORTED_PARAMETERSETS) {
            // genearte keyPair
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
            keyGen.initialize(new SLHDSAParameterSpec(parameterSet));
            KeyPair keyPair = keyGen.generateKeyPair();

            // sign data
            byte[] data = "Hello, World!".getBytes();
            Signature signer = Signature.getInstance("SHA384withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
            signer.initSign(keyPair.getPrivate());
            signer.update(data);
            byte[] signature = signer.sign();

            // verify
            Signature verifier = Signature.getInstance("SHA384withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
            verifier.initVerify(keyPair.getPublic());
            verifier.update(data);
            boolean result = verifier.verify(signature);
            assertTrue(result);

            // verify with another pulic key
            KeyPairGenerator keyGen1 = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
            keyGen1.initialize(new SLHDSAParameterSpec(parameterSet));
            KeyPair keyPair1 = keyGen1.generateKeyPair();
            Signature verifier1 = Signature.getInstance("SHA384withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
            verifier1.initVerify(keyPair1.getPublic());
            verifier1.update(data);
            assertFalse(verifier1.verify(signature));

            // verify with modified data
            data[0] ^= 0x01;
            verifier.update(data);
            assertFalse(verifier.verify(signature));
        }
    }

    @Test
    public void testSignatureAndVerificationWithDeterministic() throws Exception {
        // generate keyPair
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new SLHDSAParameterSpec("SLH-DSA-SHA2-128s"));
        KeyPair keyPair = keyGen.generateKeyPair();

        // sign data with deterministic signature
        byte[] data = "Hello, World!".getBytes();
        Signature signer = Signature.getInstance("SHAKE128withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        signer.setParameter(new SLHDSASignatureParameterSpec(true, false, null));
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        byte[] signature = signer.sign();

        // verify
        Signature verifier = Signature.getInstance("SHAKE128withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.setParameter(new SLHDSASignatureParameterSpec(true, false, null));
        verifier.initVerify(keyPair.getPublic());
        verifier.update(data);
        boolean result = verifier.verify(signature);
        assertTrue(result);
    }

    @Test
    public void testDefaultPreHashUsesSha256() {
        String parameterSet = "SLH-DSA-SHA2-128f";
        byte[] data = "SLH-DSA".getBytes(StandardCharsets.UTF_8);
        SLHDSASignatureParameterSpec params = new SLHDSASignatureParameterSpec(false, true, null);
        try (SLHDSAImpl signer = new SLHDSAImpl(parameterSet);
             SLHDSAImpl sha256 = new SLHDSAImpl(parameterSet, CryptoConstants.HASH_ALG_SHA256,
                     signer.getPublicKey(), null)) {
            byte[] signature = signer.signData(data, params);
            assertTrue(sha256.verifySignature(data, signature, params));
            assertTrue(signer.verifySignature(data, signature, params));
            assertFalse(sha256.verifySignature(data, signature, new SLHDSASignatureParameterSpec(false, false, null)));
        }
    }

    @Test
    public void testSignatureAndVerificationWithPreHash() throws Exception {
        // generate keyPair
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new SLHDSAParameterSpec("SLH-DSA-SHA2-128s"));
        KeyPair keyPair = keyGen.generateKeyPair();

        // sign data with preHashed data
        byte[] data = "Hello, World!".getBytes();
        Signature signer = Signature.getInstance("SHAKE128withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        signer.setParameter(new SLHDSASignatureParameterSpec(false, true, null));
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        byte[] signature = signer.sign();

        // verify
        Signature verifier = Signature.getInstance("SHAKE128withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.setParameter(new SLHDSASignatureParameterSpec(false, true, null));
        verifier.initVerify(keyPair.getPublic());
        verifier.update(data);
        boolean result = verifier.verify(signature);
        assertTrue(result);
    }

    @Test
    public void testSignatureAndVerificationWithContext() throws Exception {
        // generate keyPair
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new SLHDSAParameterSpec("SLH-DSA-SHA2-128s"));
        KeyPair keyPair = keyGen.generateKeyPair();

        // sign data with context
        byte[] data = "Hello, World!".getBytes();
        byte[] context = "this is context".getBytes();
        Signature signer = Signature.getInstance("SHAKE256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        signer.setParameter(new SLHDSASignatureParameterSpec(false, false, context));
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        byte[] signature = signer.sign();

        // verify
        Signature verifier = Signature.getInstance("SHAKE256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.setParameter(new SLHDSASignatureParameterSpec(false, false, context));
        verifier.initVerify(keyPair.getPublic());
        verifier.update(data);
        assertTrue(verifier.verify(signature));
        verifier.setParameter(null);
        verifier.update(data);
        assertFalse(verifier.verify(signature));

        signer.setParameter(new SLHDSASignatureParameterSpec(false, false, new byte[0]));
        signer.update(data);
        verifier.update(data);
        assertTrue(verifier.verify(signer.sign()));
    }

    @Test
    public void testSLHDSARequiresInitialization() throws Exception {
        Signature signature = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        byte[] data = "data".getBytes();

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
            signature.verify(new byte[7856]);
            fail("Expected SignatureException before initVerify");
        } catch (SignatureException expected) {
            // Expected.
        }
    }

    @Test
    public void testSLHDSARejectsWrongKeyAndParameterTypes() throws Exception {
        KeyPairGenerator rsaKeyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        rsaKeyGen.initialize(2048);
        KeyPair rsaKeyPair = rsaKeyGen.generateKeyPair();
        Signature signature = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);

        try {
            signature.initSign(rsaKeyPair.getPrivate());
            fail("Expected InvalidKeyException for RSA private key");
        } catch (InvalidKeyException expected) {
            // Expected.
        }

        try {
            signature.initVerify(rsaKeyPair.getPublic());
            fail("Expected InvalidKeyException for RSA public key");
        } catch (InvalidKeyException expected) {
            // Expected.
        }

        try {
            signature.setParameter(new ECGenParameterSpec("secp256r1"));
            fail("Expected InvalidAlgorithmParameterException for non-SLH-DSA params");
        } catch (InvalidAlgorithmParameterException expected) {
            // Expected.
        }
    }

    @Test
    public void testSLHDSAFailedInitPreservesPreviousState() throws Exception {
        KeyPair slhdsaKeyPair = generateKeyPair("SLH-DSA-SHA2-128s");
        KeyPair rsaKeyPair = generateRsaKeyPair();
        byte[] data = "SLHDSA state after failed init".getBytes(StandardCharsets.UTF_8);

        Signature signer = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        signer.initSign(slhdsaKeyPair.getPrivate());
        signer.update(data);
        try {
            signer.initSign(rsaKeyPair.getPrivate());
            fail("Expected InvalidKeyException for RSA private key");
        } catch (InvalidKeyException expected) {
            // Expected.
        }
        byte[] preservedSignature = signer.sign();
        assertTrue("Failed initSign must leave the previous signing state usable",
                verifyMessage(slhdsaKeyPair.getPublic(), data, preservedSignature));

        byte[] signature = signMessage(slhdsaKeyPair.getPrivate(), data);
        Signature verifier = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.initVerify(slhdsaKeyPair.getPublic());
        verifier.update(data);
        try {
            verifier.initVerify(rsaKeyPair.getPublic());
            fail("Expected InvalidKeyException for RSA public key");
        } catch (InvalidKeyException expected) {
            // Expected.
        }
        assertTrue("Failed initVerify must leave the previous verification state usable",
                verifier.verify(signature));
    }

    /**
     * Converts a hex string to a byte array.
     * @param hexString the hex string to convert
     * @return the byte array
     * @throws IllegalArgumentException if the string is not a valid hex string
     */
    private static byte[] hexStringToByteArray(String hexString) {
        if (hexString == null || hexString.length() % 2 != 0) {
            throw new IllegalArgumentException("Invalid hex string");
        }
        int len = hexString.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hexString.charAt(i), 16) << 4)
                                + Character.digit(hexString.charAt(i+1), 16));
        }
        return data;
    }

    private static KeyPair generateKeyPair(String parameterSet) throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(new SLHDSAParameterSpec(parameterSet));
        return keyGen.generateKeyPair();
    }

    private static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    private static byte[] signMessage(PrivateKey privateKey, byte[] message) throws Exception {
        Signature signer = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        signer.initSign(privateKey);
        signer.update(message);
        return signer.sign();
    }

    private static boolean verifyMessage(PublicKey publicKey, byte[] message, byte[] signature) throws Exception {
        Signature verifier = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.initVerify(publicKey);
        verifier.update(message);
        return verifier.verify(signature);
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] combined = new byte[first.length + second.length];
        System.arraycopy(first, 0, combined, 0, first.length);
        System.arraycopy(second, 0, combined, first.length, second.length);
        return combined;
    }

    @Test
    public void testSignatureGenerationWithGivenKeyData() throws Exception {
        // get key byte array
        byte[] pubKey = hexStringToByteArray("0D794777914C99766827F0F09CA972BE0162C10219D422ADBA1359E6AA65299C");
        byte[] privKey = hexStringToByteArray("173D04C938C1C36BF289C3C022D04B1463AE23C41AA546DA589774AC20B745C40D794777914C99766827F0F09CA972BE0162C10219D422ADBA1359E6AA65299C");
        
        // initialize public and private key
        SLHDSAParameterSpec slhdsaParameterSpec = new SLHDSAParameterSpec("SLH-DSA-SHA2-128s");
        SLHDSAPublicKeySpec publicKeySpec = new SLHDSAPublicKeySpec(pubKey, slhdsaParameterSpec);
        SLHDSAPrivateKeySpec privateKeySpec = new SLHDSAPrivateKeySpec(privKey, slhdsaParameterSpec);

        // generate public and private key
        KeyFactory keyFactory = KeyFactory.getInstance("SLH-DSA", HiTls4jProvider.PROVIDER_NAME);
        PublicKey publicKey = keyFactory.generatePublic(publicKeySpec);
        PrivateKey privateKey = keyFactory.generatePrivate(privateKeySpec);
        
        // sign data
        byte[] data = "Hello, World!".getBytes();
        Signature signer = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        signer.initSign(privateKey);
        signer.update(data);
        byte[] signature = signer.sign();
        
        // verify the signature
        Signature verifier = Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME);
        verifier.initVerify(publicKey);
        verifier.update(data);
        boolean result = verifier.verify(signature);
        assertTrue(result);
    }

    @Test
    public void testSLHDSARejectsOversizedContext() {
        try {
            new SLHDSASignatureParameterSpec(false, false, new byte[256]);
            fail("Expected IllegalArgumentException for oversized context");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
    }

    @Test
    public void testSLHDSAProviderRegistrations() throws Exception {
        assertNotNull(Signature.getInstance("SM3withSLHDSA", HiTls4jProvider.PROVIDER_NAME));
        assertNotNull(Signature.getInstance("SHA256withSLHDSA", HiTls4jProvider.PROVIDER_NAME));
        assertNotNull(Signature.getInstance("SHA384withSLHDSA", HiTls4jProvider.PROVIDER_NAME));
        assertNotNull(Signature.getInstance("SHA512withSLHDSA", HiTls4jProvider.PROVIDER_NAME));
        assertNotNull(Signature.getInstance("SHAKE128withSLHDSA", HiTls4jProvider.PROVIDER_NAME));
        assertNotNull(Signature.getInstance("SHAKE256withSLHDSA", HiTls4jProvider.PROVIDER_NAME));
    }
}
