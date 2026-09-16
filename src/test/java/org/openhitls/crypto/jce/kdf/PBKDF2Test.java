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

package org.openhitls.crypto.jce.kdf;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.interfaces.PBEKey;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.spec.InvalidKeySpecException;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class PBKDF2Test extends BaseTest {
    private static final String[][] VECTORS = {
        {"PBKDF2WithHmacSHA1", "160", "0c60c80f961f0e71f3a9b524af6012062fe037a6"},
        {"PBKDF2WithHmacSHA224", "224", "3c198cbdb9464b7857966bd05b7bc92bc1cc4e6e63155d4e490557fd"},
        {"PBKDF2WithHmacSHA256", "256", "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
        {"PBKDF2WithHmacSHA384", "384", "c0e14f06e49e32d73f9f52ddf1d0c5c7191609233631dadd76a567db42b78676"
                + "b38fc800cc53ddb642f5c74442e62be4"},
        {"PBKDF2WithHmacSHA512", "512", "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c"
                + "02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"},
        {"PBKDF2WithHmacSHA3-224", "224", "d36cad0feea8cf942860130463093a623bead21f82366f184f318b4f"},
        {"PBKDF2WithHmacSHA3-256", "256", "94613f3ee2ea730e0b06754f3fc816d4f87c9be9cbd8556b5d59b52330e333a8"},
        {"PBKDF2WithHmacSHA3-384", "384", "7d7aba341e6ac84e9938f0f5a2f63c07daa3e0584cc6db99650a75eb2948f2b959"
                + "1f591c805c9e918a2755fef7b7a3b0"},
        {"PBKDF2WithHmacSHA3-512", "512", "f7a2684630ec0f81f23abbf606278deeaad1a35053db3c066903d9114ed3fd6e44"
                + "c23dd5bddbe4e81626880cef267ef7dcf13b183194a5530f154ec57f646e2d"}
    };

    @Test
    public void testKnownAnswerVectors() throws Exception {
        for (String[] vector : VECTORS) {
            String algorithm = vector[0];
            PBEKeySpec keySpec = new PBEKeySpec("password".toCharArray(),
                    "salt".getBytes(StandardCharsets.US_ASCII), 1, Integer.parseInt(vector[1]));
            try {
                SecretKeyFactory factory = SecretKeyFactory.getInstance(
                        algorithm, HiTls4jProvider.PROVIDER_NAME);
                assertArrayEquals("Known-answer PBKDF2 mismatch for " + algorithm,
                        hex(vector[2]), factory.generateSecret(keySpec).getEncoded());
            } finally {
                keySpec.clearPassword();
            }
        }
    }

    @Test
    public void testUnicodePasswordUsesUtf8() throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec("pässwörd".toCharArray(),
                "salt".getBytes(StandardCharsets.US_ASCII), 4096, 256);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
            assertArrayEquals(hex("7aee4b7ca50d9b45480cd57eedd2f4b9fb2ba09cb7a05a592f7f8b56503efb90"),
                    factory.generateSecret(keySpec).getEncoded());
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void testEmptyPassword() throws Exception {
        String[][] vectors = {
            {"PBKDF2WithHmacSHA256", "256", "f135c27993baf98773c5cdb40a5706ce6a345cde61b000a67858650cd6a324d7"}
        };
        for (String[] vector : vectors) {
            PBEKeySpec keySpec = new PBEKeySpec(null,
                    "salt".getBytes(StandardCharsets.US_ASCII), 1, Integer.parseInt(vector[1]));
            try {
                SecretKeyFactory factory = SecretKeyFactory.getInstance(
                        vector[0], HiTls4jProvider.PROVIDER_NAME);
                assertArrayEquals(hex(vector[2]), factory.generateSecret(keySpec).getEncoded());
            } finally {
                keySpec.clearPassword();
            }
        }
    }

    @Test
    public void testPbeKeyMetadataAndKeySpecRoundTrip() throws Exception {
        char[] password = "round-trip password".toCharArray();
        byte[] salt = "round-trip salt".getBytes(StandardCharsets.US_ASCII);
        PBEKeySpec inputSpec = new PBEKeySpec(password, salt, 2048, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(
                "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
        try {
            SecretKey secretKey = factory.generateSecret(inputSpec);
            assertTrue(secretKey instanceof PBEKey);
            assertEquals("PBKDF2WithHmacSHA256", secretKey.getAlgorithm());
            assertEquals("RAW", secretKey.getFormat());

            PBEKey pbeKey = (PBEKey) secretKey;
            assertArrayEquals(password, pbeKey.getPassword());
            assertArrayEquals(salt, pbeKey.getSalt());
            assertEquals(2048, pbeKey.getIterationCount());

            PBEKeySpec outputSpec = (PBEKeySpec) factory.getKeySpec(secretKey, PBEKeySpec.class);
            try {
                assertArrayEquals(password, outputSpec.getPassword());
                assertArrayEquals(salt, outputSpec.getSalt());
                assertEquals(2048, outputSpec.getIterationCount());
                assertEquals(256, outputSpec.getKeyLength());
            } finally {
                outputSpec.clearPassword();
            }
            assertSame(secretKey, factory.translateKey(secretKey));
        } finally {
            inputSpec.clearPassword();
        }
    }

    @Test
    public void testTranslationFromAnotherJcaProvider() throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec("translate".toCharArray(),
                "translation salt".getBytes(StandardCharsets.US_ASCII), 1000, 128);
        try {
            SecretKeyFactory referenceFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            SecretKey referenceKey = referenceFactory.generateSecret(keySpec);
            SecretKeyFactory hitlsFactory = SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
            SecretKey translatedKey = hitlsFactory.translateKey(referenceKey);
            assertArrayEquals(referenceKey.getEncoded(), translatedKey.getEncoded());
            assertEquals(HiTls4jProvider.PROVIDER_NAME, hitlsFactory.getProvider().getName());
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void testTranslationPreservesForeignEncodingAndSourceState() throws Exception {
        char[] password = "foreign metadata".toCharArray();
        byte[] salt = "foreign salt".getBytes(StandardCharsets.US_ASCII);
        byte[] encoded = hex("5ac8bd00bb1e1db304884e1d5f53d230");
        char[] expectedPassword = password.clone();
        byte[] expectedSalt = salt.clone();
        byte[] expectedEncoded = encoded.clone();
        DirectPBEKey foreignKey = new DirectPBEKey(
                "PBKDF2WithHmacSHA256", password, salt, 1000, encoded);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(
                "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);

        SecretKey translatedKey = factory.translateKey(foreignKey);

        assertArrayEquals(expectedEncoded, translatedKey.getEncoded());
        assertTrue(translatedKey instanceof PBEKey);
        PBEKey translatedPbeKey = (PBEKey) translatedKey;
        assertArrayEquals(expectedPassword, translatedPbeKey.getPassword());
        assertArrayEquals(expectedSalt, translatedPbeKey.getSalt());
        assertEquals(1000, translatedPbeKey.getIterationCount());
        assertArrayEquals(expectedPassword, foreignKey.password);
        assertArrayEquals(expectedSalt, foreignKey.salt);
        assertArrayEquals(expectedEncoded, foreignKey.encoded);

        foreignKey.encoded[0] ^= 1;
        assertArrayEquals(expectedEncoded, translatedKey.getEncoded());
        foreignKey.encoded[0] ^= 1;

        translatedKey.destroy();
        assertArrayEquals(expectedPassword, foreignKey.password);
        assertArrayEquals(expectedSalt, foreignKey.salt);
        assertArrayEquals(expectedEncoded, foreignKey.encoded);
    }

    @Test
    public void testGetKeySpecDoesNotClearForeignEncoding() throws Exception {
        char[] password = "foreign spec".toCharArray();
        byte[] salt = "foreign spec salt".getBytes(StandardCharsets.US_ASCII);
        byte[] encoded = hex("00112233445566778899aabbccddeeff");
        byte[] expectedEncoded = encoded.clone();
        DirectPBEKey foreignKey = new DirectPBEKey(
                "PBKDF2WithHmacSHA256", password, salt, 2048, encoded);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(
                "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);

        PBEKeySpec keySpec = (PBEKeySpec) factory.getKeySpec(foreignKey, PBEKeySpec.class);
        try {
            assertArrayEquals(password, keySpec.getPassword());
            assertArrayEquals(salt, keySpec.getSalt());
            assertEquals(2048, keySpec.getIterationCount());
            assertEquals(encoded.length * Byte.SIZE, keySpec.getKeyLength());
        } finally {
            keySpec.clearPassword();
        }
        assertArrayEquals(expectedEncoded, foreignKey.encoded);
    }

    @Test
    public void testEqualsDoesNotClearForeignEncoding() throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec("equals".toCharArray(),
                "equals salt".getBytes(StandardCharsets.US_ASCII), 1000, 128);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
            SecretKey providerKey = factory.generateSecret(keySpec);
            byte[] encoded = providerKey.getEncoded();
            byte[] expectedEncoded = encoded.clone();
            DirectPBEKey foreignKey = new DirectPBEKey(providerKey.getAlgorithm(),
                    "unused".toCharArray(), new byte[] {1}, 1, encoded);

            assertTrue(providerKey.equals(foreignKey));
            assertArrayEquals(expectedEncoded, foreignKey.encoded);
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void testTranslationRejectsInvalidForeignMetadata() throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(
                "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
        char[] password = "invalid".toCharArray();
        byte[] salt = "invalid salt".getBytes(StandardCharsets.US_ASCII);
        byte[] encoded = new byte[16];

        assertTranslationRejected(factory, new DirectPBEKey(
                "PBKDF2WithHmacSHA256", password, salt, 1000, null));
        assertTranslationRejected(factory, new DirectPBEKey(
                "PBKDF2WithHmacSHA256", password, null, 1000, encoded));
        assertTranslationRejected(factory, new DirectPBEKey(
                "PBKDF2WithHmacSHA256", password, new byte[0], 1000, encoded));
        assertTranslationRejected(factory, new DirectPBEKey(
                "PBKDF2WithHmacSHA256", password, salt, 0, encoded));
    }

    @Test
    public void testTranslationPreservesEmptyForeignEncoding() throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec("short".toCharArray(),
                "short salt".getBytes(StandardCharsets.US_ASCII), 1000, 1);
        try {
            SecretKeyFactory referenceFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            SecretKey referenceKey = referenceFactory.generateSecret(keySpec);
            assertEquals(0, referenceKey.getEncoded().length);

            SecretKeyFactory hitlsFactory = SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
            SecretKey translatedKey = hitlsFactory.translateKey(referenceKey);
            assertArrayEquals(referenceKey.getEncoded(), translatedKey.getEncoded());
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void testHashCodeMatchesEqualSecretKeySpec() throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec("hash code".toCharArray(),
                "hash salt".getBytes(StandardCharsets.US_ASCII), 1000, 128);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
            SecretKey providerKey = factory.generateSecret(keySpec);
            SecretKeySpec secretKeySpec = new SecretKeySpec(
                    providerKey.getEncoded(), providerKey.getAlgorithm());

            assertTrue(providerKey.equals(secretKeySpec));
            assertTrue(secretKeySpec.equals(providerKey));
            assertEquals(secretKeySpec.hashCode(), providerKey.hashCode());

            Set<SecretKey> keys = new HashSet<>();
            keys.add(providerKey);
            assertTrue(keys.contains(secretKeySpec));

            keys.clear();
            keys.add(secretKeySpec);
            assertTrue(keys.contains(providerKey));
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void testDestroyedProviderKeyIsRejectedByTranslation() throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec("destroyed".toCharArray(),
                "destroyed salt".getBytes(StandardCharsets.US_ASCII), 1000, 128);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(
                "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
        try {
            SecretKey key = factory.generateSecret(keySpec);
            key.destroy();
            assertTrue(key.isDestroyed());
            assertTrue(key.equals(key));

            try {
                factory.translateKey(key);
                fail("Expected a destroyed PBKDF2 key to be rejected");
            } catch (InvalidKeyException expected) {
                assertTrue(expected.getMessage().contains("destroyed"));
            }
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void testNonByteAlignedLengthMatchesJcaBehavior() throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec("password".toCharArray(),
                "salt".getBytes(StandardCharsets.US_ASCII), 2, 129);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
            assertEquals(16, factory.generateSecret(keySpec).getEncoded().length);
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void testRejectsNonPbeKeySpec() throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(
                "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
        try {
            factory.generateSecret(new SecretKeySpec(new byte[16], "AES"));
            fail("Expected a non-PBE key specification to be rejected");
        } catch (InvalidKeySpecException expected) {
            assertTrue(expected.getMessage().contains("PBEKeySpec"));
        }
    }

    private static final class DirectPBEKey implements PBEKey {
        private static final long serialVersionUID = 1L;

        private final String algorithm;
        private final char[] password;
        private final byte[] salt;
        private final int iterationCount;
        private final byte[] encoded;

        private DirectPBEKey(String algorithm, char[] password, byte[] salt,
                int iterationCount, byte[] encoded) {
            this.algorithm = algorithm;
            this.password = password;
            this.salt = salt;
            this.iterationCount = iterationCount;
            this.encoded = encoded;
        }

        @Override
        public String getAlgorithm() {
            return algorithm;
        }

        @Override
        public String getFormat() {
            return "RAW";
        }

        @Override
        public byte[] getEncoded() {
            return encoded;
        }

        @Override
        public char[] getPassword() {
            return password == null ? null : password.clone();
        }

        @Override
        public byte[] getSalt() {
            return salt == null ? null : salt.clone();
        }

        @Override
        public int getIterationCount() {
            return iterationCount;
        }
    }

    private static void assertTranslationRejected(SecretKeyFactory factory, SecretKey key) {
        try {
            factory.translateKey(key);
            fail("Expected invalid foreign PBKDF2 metadata to be rejected");
        } catch (InvalidKeyException expected) {
            // Expected: malformed foreign state must fail through the declared SPI exception.
        }
    }

    private static byte[] hex(String value) {
        if ((value.length() & 1) != 0) {
            throw new IllegalArgumentException("Hex string must have even length");
        }
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            int high = Character.digit(value.charAt(i * 2), 16);
            int low = Character.digit(value.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("Invalid hexadecimal value");
            }
            result[i] = (byte) ((high << 4) | low);
        }
        return result;
    }
}
