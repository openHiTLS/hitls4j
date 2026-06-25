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

import org.junit.Ignore;
import org.junit.Test;
import org.openhitls.crypto.core.pqc.McElieceImpl;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.spec.McElieceGenParameterSpec;
import org.openhitls.crypto.jce.key.McElieceCiphertextKey;

import javax.crypto.KeyAgreement;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Key;
import java.security.Security;

import static org.junit.Assert.*;

@Ignore("Disabled temporarily because Classic-McEliece native key generation is too slow in the current OpenHiTLS build")
public class McElieceTest {
    static {
        Security.addProvider(new HiTls4jProvider());
    }

    // Only test 'f' variants (faster key generation) to keep test execution time reasonable.
    // The non-f variants use the same cryptographic core but with slower key generation.
    private static final String[] PARAMETER_SETS = {
        "McEliece-6688128f",
        "McEliece-6960119f",
        "McEliece-8192128f"
    };

    private static final int[][] EXPECTED_SIZES = {
        // {publicKeySize, privateKeySize, sharedKeySize}
        {1044992, 13932, 32},   // McEliece-6688128f
        {1047319, 13948, 32},   // McEliece-6960119f
        {1357824, 14120, 32}    // McEliece-8192128f
    };

    @Test
    public void testKeyGeneration() throws Exception {
        for (int i = 0; i < PARAMETER_SETS.length; i++) {
            String paramSet = PARAMETER_SETS[i];
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Classic-McEliece", HiTls4jProvider.PROVIDER_NAME);
            kpg.initialize(new McElieceGenParameterSpec(paramSet));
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
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Classic-McEliece", HiTls4jProvider.PROVIDER_NAME);
            kpg.initialize(new McElieceGenParameterSpec(paramSet));
            KeyPair keyPair = kpg.generateKeyPair();

            // Encapsulation with public key
            KeyAgreement senderAgreement = KeyAgreement.getInstance("Classic-McEliece", HiTls4jProvider.PROVIDER_NAME);
            senderAgreement.init(keyPair.getPublic());
            Key ciphertextKey = senderAgreement.doPhase(null, true);
            byte[] senderSharedSecret = senderAgreement.generateSecret();

            assertNotNull("Ciphertext should not be null for " + paramSet, ciphertextKey);
            assertTrue("Ciphertext key should be McElieceCiphertextKey",
                    ciphertextKey instanceof McElieceCiphertextKey);
            assertNotNull("Sender shared secret should not be null for " + paramSet, senderSharedSecret);
            assertEquals("Shared key length mismatch for " + paramSet,
                    EXPECTED_SIZES[i][2], senderSharedSecret.length);

            // Decapsulation with private key
            KeyAgreement receiverAgreement = KeyAgreement.getInstance("Classic-McEliece", HiTls4jProvider.PROVIDER_NAME);
            receiverAgreement.init(keyPair.getPrivate());
            receiverAgreement.doPhase(ciphertextKey, true);
            byte[] receiverSharedSecret = receiverAgreement.generateSecret();

            assertNotNull("Receiver shared secret should not be null for " + paramSet, receiverSharedSecret);
            assertArrayEquals("Shared secrets should match for " + paramSet,
                    senderSharedSecret, receiverSharedSecret);
        }
    }

    @Test
    public void testInvalidKeyAgreementUsage() throws Exception {
        KeyAgreement keyAgreement = KeyAgreement.getInstance("Classic-McEliece", HiTls4jProvider.PROVIDER_NAME);
        try {
            keyAgreement.doPhase(null, true);
            fail("Expected IllegalStateException before init");
        } catch (IllegalStateException expected) {
            // Expected.
        }

        try {
            keyAgreement.init(new SecretKeySpec(new byte[16], "AES"));
            fail("Expected InvalidKeyException for non-McEliece key");
        } catch (java.security.InvalidKeyException expected) {
            // Expected.
        }
    }

    @Test
    public void testImportedKeysAreDefensivelyCopied() {
        McElieceImpl generated = new McElieceImpl(PARAMETER_SETS[0]);
        McElieceImpl importedPublic = null;
        McElieceImpl importedPrivate = null;
        try {
            byte[] encapKey = generated.getEK();
            byte[] decapKey = generated.getDk();
            byte[] expectedEncapKey = encapKey.clone();
            byte[] expectedDecapKey = decapKey.clone();
            importedPublic = new McElieceImpl(PARAMETER_SETS[0], encapKey, null);
            importedPrivate = new McElieceImpl(PARAMETER_SETS[0], null, decapKey);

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
