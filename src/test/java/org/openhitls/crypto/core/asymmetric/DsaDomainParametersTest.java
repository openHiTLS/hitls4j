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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;

public class DsaDomainParametersTest extends BaseTest {
    private static final BigInteger ONE = BigInteger.ONE;

    private static byte[] bytes(BigInteger v, int size) {
        byte[] raw = v.toByteArray(), out = new byte[size];
        System.arraycopy(
                raw,
                Math.max(0, raw.length - size),
                out,
                Math.max(0, size - raw.length),
                Math.min(size, raw.length));
        return out;
    }

    private static void independentCheck(DSAImpl.DomainParameters r, int l, int n, String hash)
            throws Exception {
        MessageDigest md = MessageDigest.getInstance(hash);
        BigInteger seed = new BigInteger(1, r.getSeed()),
                mod = ONE.shiftLeft(r.getSeed().length * 8);
        BigInteger q =
                new BigInteger(1, md.digest(r.getSeed()))
                        .and(ONE.shiftLeft(n - 1).subtract(ONE))
                        .setBit(n - 1)
                        .setBit(0);
        assertEquals(q, r.getQ());
        assertTrue(q.isProbablePrime(128));
        assertTrue(r.getP().isProbablePrime(128));
        int outBits = md.getDigestLength() * 8,
                blocks = (l + outBits - 1) / outBits - 1,
                b = l - 1 - blocks * outBits;
        BigInteger w = BigInteger.ZERO;
        long offset = 1L + r.getCounter() * (blocks + 1L);
        for (int j = 0; j <= blocks; j++) {
            byte[] input =
                    bytes(seed.add(BigInteger.valueOf(offset + j)).mod(mod), r.getSeed().length);
            BigInteger v = new BigInteger(1, md.digest(input));
            if (j == blocks) v = v.and(ONE.shiftLeft(b).subtract(ONE));
            w = w.add(v.shiftLeft(j * outBits));
        }
        BigInteger x = w.add(ONE.shiftLeft(l - 1));
        assertEquals(x.subtract(x.mod(q.shiftLeft(1))).add(ONE), r.getP());
        BigInteger exponent = r.getP().subtract(ONE).divide(q);
        if (r.getIndex() == -1) assertEquals(r.getH().modPow(exponent, r.getP()), r.getG());
        else {
            byte[] input = Arrays.copyOf(r.getSeed(), r.getSeed().length + 7);
            int s = r.getSeed().length;
            input[s] = 'g';
            input[s + 1] = 'g';
            input[s + 2] = 'e';
            input[s + 3] = 'n';
            input[s + 4] = (byte) r.getIndex();
            BigInteger g = BigInteger.ZERO;
            for (int count = 1; count <= 65535; count++) {
                input[s + 5] = (byte) (count >>> 8);
                input[s + 6] = (byte) count;
                g = new BigInteger(1, md.digest(input)).modPow(exponent, r.getP());
                if (g.compareTo(ONE) > 0) break;
            }
            assertEquals(g, r.getG());
        }
    }

    @Test
    public void testRejectsDigestShorterThanQ() {
        assertThrows(IllegalArgumentException.class,
                () -> DSAImpl.generateDomainParameters(2048, 224, "SHA-1", 0, 28));
        assertThrows(IllegalArgumentException.class,
                () -> DSAImpl.generateDomainParameters(2048, 256, "SHA-1", 0, 32));
        assertThrows(IllegalArgumentException.class,
                () -> DSAImpl.generateDomainParameters(2048, 256, "SHA2-224", 0, 32));
    }

    @Test
    public void testRejectsInvalidHashNames() {
        byte[] input = {1};
        for (String hash : new String[] {null, "", "SHA2-1", "BADHASH"}) {
            assertThrows(IllegalArgumentException.class,
                    () -> DSAImpl.generateDomainParameters(1024, 160, hash, 0, 20));
            assertThrows(IllegalArgumentException.class,
                    () -> DSAImpl.verifyPq(input, input, input, 0, hash));
            assertThrows(IllegalArgumentException.class,
                    () -> DSAImpl.verifyG(input, input, input, input, 0, hash));
        }
    }

    @Test
    public void testAllDomainSizesAndIndependentHashArithmetic() throws Exception {
        int[][] sizes = {
            {1024, 160, 0},
            {2048, 224, 255},
            {2048, 256, 1},
            {3072, 256, 3},
            {2048, 256, -1},
            {2048, 256, 5}
        };
        String[] hashes = {"SHA-1", "SHA-224", "SHA-256", "SHA-512", "SHA-256", "SHA-384"};
        String[] aliases = {"SHA1", "SHA2-224", "SHA2-256", "SHA2-512", "SHA256", "SHA2-384"};
        for (int i = 0; i < sizes.length; i++) {
            int[] s = sizes[i];
            int seedLength = s[1] / 8 + 3;
            DSAImpl.DomainParameters r =
                    DSAImpl.generateDomainParameters(s[0], s[1], aliases[i], s[2], seedLength);
            assertEquals(s[2], r.getIndex());
            assertEquals(seedLength, r.getSeed().length);
            if (s[2] == -1) {
                assertTrue(r.getH().compareTo(ONE) > 0);
            } else {
                assertEquals(BigInteger.ZERO, r.getH());
            }
            independentCheck(r, s[0], s[1], hashes[i]);
            byte[] encodedP = r.getP().toByteArray();
            byte[] encodedQ = r.getQ().toByteArray();
            assertTrue(DSAImpl.verifyPq(encodedP, encodedQ, r.getSeed(), r.getCounter(), hashes[i]));
            assertTrue(DSAImpl.verifyG(encodedP, encodedQ, r.getG().toByteArray(),
                    r.getSeed(), r.getIndex(), hashes[i]));
            byte[] p = bytes(r.getP(), s[0] / 8),
                    q = bytes(r.getQ(), s[1] / 8),
                    g = bytes(r.getG(), s[0] / 8),
                    seed = r.getSeed();
            assertTrue(DSAImpl.verifyPq(p, q, seed, r.getCounter(), hashes[i]));
            assertFalse(DSAImpl.verifyPq(p, q, seed, r.getCounter() + 1, hashes[i]));
            assertTrue(DSAImpl.verifyG(p, q, g, seed, r.getIndex(), hashes[i]));
            assertFalse(
                    DSAImpl.verifyG(
                            p, q, new byte[] {1}, seed, r.getIndex(), hashes[i]));
            if (r.getIndex() >= 0)
                assertFalse(
                        DSAImpl.verifyG(
                                p, q, g, seed, (r.getIndex() + 1) & 255, hashes[i]));
            seed[0] ^= 1;
            assertFalse(DSAImpl.verifyPq(p, q, seed, r.getCounter(), hashes[i]));
            p[p.length - 1] ^= 1;
            assertFalse(DSAImpl.verifyPq(p, q, r.getSeed(), r.getCounter(), hashes[i]));
        }
    }
}
