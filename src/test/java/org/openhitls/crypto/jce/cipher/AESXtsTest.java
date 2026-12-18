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

package org.openhitls.crypto.jce.cipher;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.core.symmetric.SymmetricCipherImpl;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

import java.nio.ByteBuffer;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class AESXtsTest extends BaseTest {
    private static byte[] sequence(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) bytes[i] = (byte) i;
        return bytes;
    }

    private static byte[] hex(String value) {
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

    private static Cipher cipher(int size, int operation) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/XTS/NoPadding", HiTls4jProvider.PROVIDER_NAME);
        cipher.init(
                operation,
                new SecretKeySpec(sequence(size), "AES"),
                new IvParameterSpec(sequence(16)));
        return cipher;
    }

    @Test
    public void testKnownAnswersAndCiphertextStealing() throws Exception {
        // Independently calculated using Python cryptography's OpenSSL XTS backend.
        String[][] expected = {
            {
                "b62412371f8d7cf1e27c05af1a83d9b9",
                "2095a3d6b9bd62e3a31d6f77ca674531b6",
                "6893fb9867b3982bf0415031253b1cacb62412371f8d7cf1e27c05af1a83d9",
                "b62412371f8d7cf1e27c05af1a83d9b9ec410e71eb4525fb59854e22d58d3b8f",
                "b62412371f8d7cf1e27c05af1a83d9b9466ad03b278f5d89e4bb587c13bbce0dec410e71eb4525fb59854e22d58d3b"
            },
            {
                "b82298441f93d2a0ad34668c7df66e4c",
                "02044b67146e6a91bf0cc1fee7cd8812b8",
                "e0974e818d442f9dff82aedfbdd2a4f7b82298441f93d2a0ad34668c7df66e",
                "b82298441f93d2a0ad34668c7df66e4c9ce4d6a936a41f0f8983a38c00a32efd",
                "b82298441f93d2a0ad34668c7df66e4ce15e4259a87fff59192e0700484221449ce4d6a936a41f0f8983a38c00a32e"
            }
        };
        for (int k = 0; k < 2; k++) {
            for (String answer : expected[k]) {
                byte[] ct = hex(answer);
                byte[] pt = sequence(ct.length);
                Cipher enc = cipher(k == 0 ? 32 : 64, Cipher.ENCRYPT_MODE);
                assertArrayEquals(ct, enc.doFinal(pt));
                if (pt.length == 16 || pt.length == 17) {
                    assertArrayEquals(ct, enc.doFinal(pt));
                }
                assertArrayEquals(pt, cipher(k == 0 ? 32 : 64, Cipher.DECRYPT_MODE).doFinal(ct));
                for (int split = 1; split < pt.length; split++) {
                    assertNull(enc.update(pt, 0, split));
                    assertEquals(pt.length, enc.getOutputSize(pt.length - split));
                    assertArrayEquals(ct, enc.doFinal(pt, split, pt.length - split));
                }
            }
        }
    }

    @Test
    public void testChangingTweakChangesCiphertext() throws Exception {
        for (int size : new int[] {32, 64}) {
            Cipher enc = cipher(size, Cipher.ENCRYPT_MODE);
            byte[] plaintext = sequence(47);
            byte[] first = enc.doFinal(plaintext);

            byte[] tweak = sequence(16);
            tweak[0] ^= 1;
            SecretKeySpec key = new SecretKeySpec(sequence(size), "AES");
            IvParameterSpec newTweak = new IvParameterSpec(tweak);
            enc.init(Cipher.ENCRYPT_MODE, key, newTweak);
            byte[] second = enc.doFinal(plaintext);
            assertFalse(Arrays.equals(first, second));

            enc.init(Cipher.DECRYPT_MODE, key, newTweak);
            assertArrayEquals(plaintext, enc.doFinal(second));
        }
    }

    @Test
    public void testShortDataUnitClearsBufferedInput() throws Exception {
        for (int mode : new int[] {Cipher.ENCRYPT_MODE, Cipher.DECRYPT_MODE}) {
            Cipher xts = cipher(32, mode);
            byte[] input = sequence(16);
            byte[] expected = cipher(32, mode).doFinal(input);

            xts.update(sequence(8));
            assertThrows(IllegalBlockSizeException.class, () -> xts.doFinal());
            assertEquals(0, xts.getOutputSize(0));
            assertArrayEquals(expected, xts.doFinal(input));

            xts.update(sequence(8));
            assertThrows(IllegalBlockSizeException.class, () -> xts.doFinal(new byte[8], 0));
            assertEquals(0, xts.getOutputSize(0));
            assertArrayEquals(expected, xts.doFinal(input));
        }
    }

    @Test
    public void testSingleCallWithNonZeroOffsets() throws Exception {
        byte[] input = sequence(55);
        byte[] original = input.clone();
        byte[] plaintext = Arrays.copyOfRange(input, 3, 50);
        byte[] expected = cipher(32, Cipher.ENCRYPT_MODE).doFinal(plaintext);
        assertArrayEquals(expected, cipher(32, Cipher.ENCRYPT_MODE).doFinal(input, 3, 47));
        assertArrayEquals(original, input);

        System.arraycopy(expected, 0, input, 3, expected.length);
        Cipher dec = cipher(32, Cipher.DECRYPT_MODE);
        assertEquals(47, dec.doFinal(input, 3, 47, input, 5));
        assertArrayEquals(plaintext, Arrays.copyOfRange(input, 5, 52));
    }

    @Test
    public void testShortBufferRetryAndInPlace() throws Exception {
        Cipher enc = cipher(64, Cipher.ENCRYPT_MODE);
        byte[] pt = sequence(47);
        byte[] expected = cipher(64, Cipher.ENCRYPT_MODE).doFinal(pt);
        assertEquals(0, enc.update(pt, 0, 13, new byte[0], 0));
        assertThrows(ShortBufferException.class, () -> enc.doFinal(pt, 13, 34, new byte[46], 0));
        byte[] result = new byte[50];
        assertEquals(47, enc.doFinal(pt, 13, 34, result, 3));
        assertArrayEquals(expected, Arrays.copyOfRange(result, 3, 50));
        assertEquals(47, enc.doFinal(pt, 0, pt.length, pt, 0));
        assertArrayEquals(expected, pt);
        Cipher dec = cipher(64, Cipher.DECRYPT_MODE);
        ByteBuffer input = ByteBuffer.allocateDirect(pt.length);
        input.put(pt).flip();
        ByteBuffer output = ByteBuffer.allocateDirect(pt.length);
        assertEquals(pt.length, dec.doFinal(input, output));
        output.flip();
        byte[] decoded = new byte[pt.length];
        output.get(decoded);
        assertArrayEquals(sequence(47), decoded);
    }

    @Test
    public void testDirectCoreRejectsRepeatedUpdates() throws Exception {
        try (SymmetricCipherImpl core =
                new SymmetricCipherImpl("AES", "XTS", sequence(64), sequence(16), 1)) {
            assertThrows(IllegalArgumentException.class, () -> core.update(sequence(15), 0, 15));
            assertArrayEquals(
                    hex("02044b67146e6a91bf0cc1fee7cd8812b8"), core.update(sequence(17), 0, 17));
            assertThrows(IllegalStateException.class, () -> core.update(sequence(16), 0, 16));
        }
        InvalidKeyException error = assertThrows(InvalidKeyException.class, () -> {
            Cipher invalid = Cipher.getInstance("AES/XTS/PKCS5Padding", HiTls4jProvider.PROVIDER_NAME);
            invalid.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sequence(32), "AES"),
                    new IvParameterSpec(sequence(16)));
        });
        assertTrue(error.getCause() instanceof IllegalArgumentException);
        assertTrue(error.getCause().getMessage().contains("NOPADDING"));
    }

    @Test
    public void testInvalidParametersAndReinitialization() throws Exception {
        Cipher invalid = cipher(32, Cipher.ENCRYPT_MODE);
        for (int length : new int[] {0, 1, 15}) {
            assertThrows(IllegalBlockSizeException.class, () -> invalid.doFinal(sequence(length)));
        }
        for (int size : new int[] {16, 24, 48}) {
            assertThrows(InvalidKeyException.class, () -> invalid.init(
                    Cipher.ENCRYPT_MODE, new SecretKeySpec(sequence(size), "AES"),
                    new IvParameterSpec(sequence(16))));
        }
        assertThrows(InvalidAlgorithmParameterException.class, () -> invalid.init(
                Cipher.ENCRYPT_MODE, new SecretKeySpec(sequence(32), "AES"),
                new IvParameterSpec(sequence(15))));
        Cipher enc = cipher(32, Cipher.ENCRYPT_MODE);
        enc.update(sequence(11));
        enc.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(sequence(32), "AES"),
                new IvParameterSpec(sequence(16)));
        assertArrayEquals(hex("b62412371f8d7cf1e27c05af1a83d9b9"), enc.doFinal(sequence(16)));
        enc.update(sequence(16));
        assertArrayEquals(hex("b62412371f8d7cf1e27c05af1a83d9b9"), enc.doFinal());
        assertThrows(IllegalArgumentException.class, () -> enc.getOutputSize(16777217));
    }
}
