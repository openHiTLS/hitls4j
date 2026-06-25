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

import org.junit.Test;
import org.openhitls.crypto.core.pqc.FrodoKEMImpl;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.spec.FrodoKEMGenParameterSpec;
import org.openhitls.crypto.jce.spec.FrodoKEMParameterSpec;
import org.openhitls.crypto.jce.key.FrodoKEMCiphertextKey;

import javax.crypto.KeyAgreement;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Key;
import java.security.Security;
import java.util.Arrays;

import static org.junit.Assert.*;

public class FrodoKEMTest {
    static {
        Security.addProvider(new HiTls4jProvider());
    }

    private static final String[] PARAMETER_SETS = {
        "FrodoKEM-640-SHAKE",
        "FrodoKEM-640-AES",
        "FrodoKEM-976-SHAKE",
        "FrodoKEM-976-AES",
        "FrodoKEM-1344-SHAKE",
        "FrodoKEM-1344-AES"
    };

    private static final int[][] EXPECTED_SIZES = {
        // {publicKeySize, privateKeySize, sharedKeySize}
        {9616, 19888, 16},     // FrodoKEM-640-SHAKE
        {9616, 19888, 16},     // FrodoKEM-640-AES
        {15632, 31296, 24},    // FrodoKEM-976-SHAKE
        {15632, 31296, 24},    // FrodoKEM-976-AES
        {21520, 43088, 32},    // FrodoKEM-1344-SHAKE
        {21520, 43088, 32}     // FrodoKEM-1344-AES
    };

    @Test
    public void testKeyGeneration() throws Exception {
        for (int i = 0; i < PARAMETER_SETS.length; i++) {
            String paramSet = PARAMETER_SETS[i];
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
            kpg.initialize(new FrodoKEMGenParameterSpec(paramSet));
            KeyPair keyPair = kpg.generateKeyPair();

            assertNotNull("Public key should not be null for " + paramSet, keyPair.getPublic());
            assertNotNull("Private key should not be null for " + paramSet, keyPair.getPrivate());
            assertEquals("Public key length mismatch for " + paramSet,
                    EXPECTED_SIZES[i][0], keyPair.getPublic().getEncoded().length);
            assertEquals("Private key length mismatch for " + paramSet,
                    EXPECTED_SIZES[i][1], keyPair.getPrivate().getEncoded().length);
        }
    }

    @Test
    public void testEncapsulateDecapsulate() throws Exception {
        for (int i = 0; i < PARAMETER_SETS.length; i++) {
            String paramSet = PARAMETER_SETS[i];
            // Generate key pair
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
            kpg.initialize(new FrodoKEMGenParameterSpec(paramSet));
            KeyPair keyPair = kpg.generateKeyPair();

            // Encapsulation with public key
            KeyAgreement senderAgreement = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
            senderAgreement.init(keyPair.getPublic());
            Key ciphertextKey = senderAgreement.doPhase(null, true);
            byte[] senderSharedSecret = senderAgreement.generateSecret();

            assertNotNull("Ciphertext should not be null for " + paramSet, ciphertextKey);
            assertTrue("Ciphertext key should be FrodoKEMCiphertextKey",
                    ciphertextKey instanceof FrodoKEMCiphertextKey);
            assertNotNull("Sender shared secret should not be null for " + paramSet, senderSharedSecret);
            assertEquals("Shared key length mismatch for " + paramSet,
                    EXPECTED_SIZES[i][2], senderSharedSecret.length);

            // Decapsulation with private key
            KeyAgreement receiverAgreement = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
            receiverAgreement.init(keyPair.getPrivate());
            receiverAgreement.doPhase(ciphertextKey, true);
            byte[] receiverSharedSecret = receiverAgreement.generateSecret();

            assertNotNull("Receiver shared secret should not be null for " + paramSet, receiverSharedSecret);
            assertArrayEquals("Shared secrets should match for " + paramSet,
                    senderSharedSecret, receiverSharedSecret);
        }
    }

    @Test
    public void testRejectsWrongPrivateKeyAndModifiedCiphertext() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        kpg.initialize(new FrodoKEMGenParameterSpec("FrodoKEM-640-SHAKE"));
        KeyPair keyPair = kpg.generateKeyPair();

        KeyAgreement senderAgreement = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        senderAgreement.init(keyPair.getPublic());
        Key ciphertextKey = senderAgreement.doPhase(null, true);
        byte[] senderSharedSecret = senderAgreement.generateSecret();

        KeyPair wrongKeyPair = kpg.generateKeyPair();
        KeyAgreement wrongReceiver = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        wrongReceiver.init(wrongKeyPair.getPrivate());
        wrongReceiver.doPhase(ciphertextKey, true);
        assertFalse("Shared secret should differ with another private key",
                Arrays.equals(senderSharedSecret, wrongReceiver.generateSecret()));

        byte[] modifiedCiphertext = ciphertextKey.getEncoded();
        modifiedCiphertext[0] ^= 0x01;
        KeyAgreement modifiedReceiver = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        modifiedReceiver.init(keyPair.getPrivate());
        modifiedReceiver.doPhase(new FrodoKEMCiphertextKey(modifiedCiphertext), true);
        assertFalse("Shared secret should differ with modified ciphertext",
                Arrays.equals(senderSharedSecret, modifiedReceiver.generateSecret()));
    }

    @Test
    public void testReinitClearsPendingEncapsulationSecret() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        kpg.initialize(new FrodoKEMGenParameterSpec("FrodoKEM-640-SHAKE"));

        KeyPair firstPair = kpg.generateKeyPair();
        KeyPair secondPair = kpg.generateKeyPair();

        KeyAgreement reusedAgreement = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        reusedAgreement.init(firstPair.getPublic());
        Key firstCiphertextKey = reusedAgreement.doPhase(null, true);

        KeyAgreement firstReceiver = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        firstReceiver.init(firstPair.getPrivate());
        firstReceiver.doPhase(firstCiphertextKey, true);
        byte[] staleSecret = firstReceiver.generateSecret();

        KeyAgreement secondSender = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        secondSender.init(secondPair.getPublic());
        Key secondCiphertextKey = secondSender.doPhase(null, true);
        byte[] expectedSecondSecret = secondSender.generateSecret();

        reusedAgreement.init(secondPair.getPrivate());
        reusedAgreement.doPhase(secondCiphertextKey, true);
        byte[] actualSecret = reusedAgreement.generateSecret();

        assertArrayEquals("Reinitialized agreement should decapsulate the new ciphertext",
                expectedSecondSecret, actualSecret);
        assertFalse("Reinitialized agreement must not return a stale encapsulation secret",
                Arrays.equals(staleSecret, actualSecret));
    }

    @Test
    public void testFailedInitClearsPendingEncapsulationSecret() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        kpg.initialize(new FrodoKEMGenParameterSpec("FrodoKEM-640-SHAKE"));
        KeyPair keyPair = kpg.generateKeyPair();

        KeyAgreement keyAgreement = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        keyAgreement.init(keyPair.getPublic());
        keyAgreement.doPhase(null, true);

        try {
            keyAgreement.init(keyPair.getPublic(), new FrodoKEMParameterSpec("FrodoKEM-invalid"));
            fail("Expected InvalidKeyException for unsupported FrodoKEM parameter set");
        } catch (java.security.InvalidKeyException expected) {
            // Expected.
        }

        try {
            keyAgreement.generateSecret();
            fail("Failed init must clear the pending encapsulation secret");
        } catch (IllegalStateException expected) {
            // Expected.
        }
    }

    @Test
    public void testInvalidKeyAgreementUsage() throws Exception {
        KeyAgreement keyAgreement = KeyAgreement.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        try {
            keyAgreement.doPhase(null, true);
            fail("Expected IllegalStateException before init");
        } catch (IllegalStateException expected) {
            // Expected.
        }

        try {
            keyAgreement.init(new SecretKeySpec(new byte[16], "AES"));
            fail("Expected InvalidKeyException for non-FrodoKEM key");
        } catch (java.security.InvalidKeyException expected) {
            // Expected.
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("FrodoKEM", HiTls4jProvider.PROVIDER_NAME);
        kpg.initialize(new FrodoKEMGenParameterSpec("FrodoKEM-640-SHAKE"));
        KeyPair keyPair = kpg.generateKeyPair();

        keyAgreement.init(keyPair.getPublic());
        try {
            keyAgreement.generateSecret();
            fail("Expected IllegalStateException before encapsulation phase");
        } catch (IllegalStateException expected) {
            // Expected.
        }

        try {
            keyAgreement.doPhase(null, false);
            fail("Expected IllegalStateException for non-final FrodoKEM phase");
        } catch (IllegalStateException expected) {
            // Expected.
        }
    }

    @Test
    public void testImportedKeysAreDefensivelyCopied() {
        FrodoKEMImpl generated = new FrodoKEMImpl("FrodoKEM-640-SHAKE");
        FrodoKEMImpl importedPublic = null;
        FrodoKEMImpl importedPrivate = null;
        try {
            byte[] encapKey = generated.getEK();
            byte[] decapKey = generated.getDk();
            byte[] expectedEncapKey = encapKey.clone();
            byte[] expectedDecapKey = decapKey.clone();
            importedPublic = new FrodoKEMImpl("FrodoKEM-640-SHAKE", encapKey, null);
            importedPrivate = new FrodoKEMImpl("FrodoKEM-640-SHAKE", null, decapKey);

            encapKey[0] ^= 1;
            decapKey[0] ^= 1;
            assertArrayEquals(expectedEncapKey, importedPublic.getEK());
            assertArrayEquals(expectedDecapKey, importedPrivate.getDk());

            byte[] returnedEncapKey = importedPublic.getEK();
            returnedEncapKey[0] ^= 1;
            assertArrayEquals(expectedEncapKey, importedPublic.getEK());

            byte[][] encapsulation = importedPublic.encapsulate();
            assertArrayEquals(encapsulation[1], importedPrivate.decapsulate(encapsulation[0]));
        } finally {
            generated.close();
            if (importedPublic != null) {
                importedPublic.close();
            }
            if (importedPrivate != null) {
                importedPrivate.close();
            }
        }
    }
}
