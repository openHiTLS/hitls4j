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
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

import java.math.BigInteger;
import java.security.SecureRandom;

public class RsaAuxiliaryKeyGenTest extends BaseTest {
    private static final BigInteger E = BigInteger.valueOf(65537);

    private static BigInteger oracle(BigInteger x, BigInteger first, BigInteger second) {
        BigInteger a = first.isProbablePrime(128) ? first : first.nextProbablePrime();
        BigInteger b = second.isProbablePrime(128) ? second : second.nextProbablePrime();
        BigInteger twice = a.shiftLeft(1), step = twice.multiply(b);
        BigInteger r =
                b.modInverse(twice).multiply(b).subtract(twice.modInverse(b).multiply(twice));
        BigInteger candidate = x.add(r.subtract(x).mod(step));
        for (int i = 0; i < 20 * x.bitLength(); i++, candidate = candidate.add(step)) {
            if (candidate.subtract(BigInteger.ONE).gcd(E).equals(BigInteger.ONE)
                    && candidate.isProbablePrime(128)) return candidate;
        }
        throw new AssertionError("No factor in candidate search");
    }

    @Test
    public void testNativeKnownAnswersAndReplay() {
        // openHiTLS SDV_CRYPTO_RSA_SEED_KEYGEN_TC001 (1024-bit).
        BigInteger xp = new BigInteger(
                "fd2754f4cb63a9a8ae211bbfad7456e4eae1573b6f27c49734f77622272863371b7ddf4d3faf93d146f9b398ad55a0cb2d77764d50d961e2c62b310e0f141acc", 16);
        BigInteger xp2 = new BigInteger("1bec28ce1cf5866f5025e9f7ec7b7ed77269", 16);
        BigInteger xq = new BigInteger(
                "cc7742d418257a729f83a819ca8438723c0f159687c1c115975c954289af208227f2ce920ae294167ebd40ac37307ae7efa4e648f1c0ee90d62bd8f74cd23ed3", 16);
        BigInteger xq1 = new BigInteger("14f345193982918a314c421abffe3a1b486f", 16);
        BigInteger xq2 = new BigInteger("184b9dc71263604601472aebedaae669277b", 16);
        BigInteger expectedP = new BigInteger(
                "fd2754f4cb63a9a8ae211bbfad7456e4eae1573b6f27c49734f77626ab94ce49adaad2b3b5692e1b1046d235c9cbaa7e008520aa90497da67504e3c2d316cf0f", 16);
        BigInteger expectedQ = new BigInteger(
                "cc7742d418257a729f83a819ca8438723c0f159687c1c115975c9545c9828bc0e2d5caf278f356722308aff2935ad6520928d0aecc6a5fa42fb35456d83d077f", 16);
        assertEquals(expectedQ, oracle(xq, xq1, xq2));
        // The second Xp1 is composite and reaches the same auxiliary prime as the first.
        for (String seed : new String[] {"17867779984800d61877a505f2da064fe223", "17867779984800d61877a505f2da064fe221"}) {
            BigInteger xp1 = new BigInteger(seed, 16);
            RsaAuxiliaryKeyGen.Result result =
                    RsaAuxiliaryKeyGen.generateFromSeeds(1024, E, xp, xp1, xp2, xq, xq1, xq2);
            assertEquals(expectedP, result.getP());
            assertEquals(expectedQ, result.getQ());
            assertEquals(oracle(xp, xp1, xp2), result.getP());
            assertEquals(xp, result.getXP());
            assertEquals(xq, result.getXQ());
            check(result, 1024);
            RsaAuxiliaryKeyGen.Result replay =
                    RsaAuxiliaryKeyGen.generateFromSeeds(1024, E, xp, xp1, xp2, xq, xq1, xq2);
            assertReplay(result, replay);
        }
    }

    private static void assertReplay(RsaAuxiliaryKeyGen.Result expected, RsaAuxiliaryKeyGen.Result actual) {
        assertEquals(expected.getN(), actual.getN());
        assertEquals(expected.getE(), actual.getE());
        assertEquals(expected.getD(), actual.getD());
        assertEquals(expected.getP(), actual.getP());
        assertEquals(expected.getQ(), actual.getQ());
        assertEquals(expected.getDP(), actual.getDP());
        assertEquals(expected.getDQ(), actual.getDQ());
        assertEquals(expected.getQInv(), actual.getQInv());
        assertEquals(expected.getXP(), actual.getXP());
        assertEquals(expected.getXQ(), actual.getXQ());
    }

    private static void check(RsaAuxiliaryKeyGen.Result key, int bits) {
        BigInteger p = key.getP(), q = key.getQ(), one = BigInteger.ONE;
        assertTrue(p.isProbablePrime(128));
        assertTrue(q.isProbablePrime(128));
        assertEquals(bits, key.getN().bitLength());
        assertEquals(p.multiply(q), key.getN());
        BigInteger pm = p.subtract(one),
                qm = q.subtract(one),
                lambda = pm.divide(pm.gcd(qm)).multiply(qm);
        assertEquals(E.modInverse(lambda), key.getD());
        assertEquals(key.getD().mod(pm), key.getDP());
        assertEquals(key.getD().mod(qm), key.getDQ());
        assertEquals(q.modInverse(p), key.getQInv());
        BigInteger message = BigInteger.valueOf(42);
        assertEquals(message, message.modPow(E, key.getN()).modPow(key.getD(), key.getN()));
    }

    @Test
    public void testRandomXSamplingBounds() {
        // For half = 8, ceil(sqrt(2^15)) = 182. The old lower bound was 192.
        SecureRandom random = new SecureRandom() {
            private final int[] candidates = {181, 201, 182, 200};
            private int index;

            @Override
            public void nextBytes(byte[] bytes) {
                bytes[0] = (byte) candidates[index++];
            }
        };
        BigInteger upper = BigInteger.valueOf(200);
        assertEquals(BigInteger.valueOf(182), RsaAuxiliaryKeyGen.randomX(8, upper, random));
        assertEquals(upper, RsaAuxiliaryKeyGen.randomX(8, upper, random));
    }

    @Test
    public void testReplaySeparationBoundary() {
        BigInteger xp = BigInteger.valueOf(13).shiftLeft(1020);
        BigInteger threshold = BigInteger.ONE.shiftLeft(1024 - 100);
        BigInteger boundary = xp.add(threshold);
        BigInteger a = BigInteger.ONE.shiftLeft(170).add(BigInteger.ONE);
        BigInteger b = a.add(BigInteger.valueOf(600));
        BigInteger c = a.add(BigInteger.valueOf(1600));
        BigInteger d = a.add(BigInteger.valueOf(2600));
        for (BigInteger xq : new BigInteger[] {boundary.subtract(BigInteger.ONE), boundary}) {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> RsaAuxiliaryKeyGen.generateFromSeeds(2048, E, xp, c, d, xq, a, b));
        }

        BigInteger xq = boundary.add(BigInteger.ONE);
        RsaAuxiliaryKeyGen.Result key =
                RsaAuxiliaryKeyGen.generateFromSeeds(2048, E, xp, c, d, xq, a, b);
        assertTrue(key.getP().subtract(key.getQ()).abs().compareTo(threshold) > 0);

        // Swapping the auxiliary seeds keeps Xp and Xq valid but brings p and q too close.
        assertThrows(
                IllegalStateException.class,
                () -> RsaAuxiliaryKeyGen.generateFromSeeds(2048, E, xp, a, b, xq, c, d));
    }

    @Test
    public void testAllRegisteredSizesGenerateAndReplay() {
        for (int bits : new int[] {2048, 3072, 4096}) {
            BigInteger a = BigInteger.ONE.shiftLeft(170).add(BigInteger.ONE),
                    b = a.add(BigInteger.valueOf(600));
            BigInteger c = a.add(BigInteger.valueOf(1600)), d = a.add(BigInteger.valueOf(2600));
            RsaAuxiliaryKeyGen.Result key = RsaAuxiliaryKeyGen.generate(bits, E, a, b, c, d);
            check(key, bits);
            assertEquals(oracle(key.getXP(), a, b), key.getP());
            assertEquals(oracle(key.getXQ(), c, d), key.getQ());
            RsaAuxiliaryKeyGen.Result replay =
                    RsaAuxiliaryKeyGen.generateFromSeeds(
                            bits, E, key.getXP(), a, b, key.getXQ(), c, d);
            assertReplay(key, replay);
        }
    }

    @Test
    public void testRejectsInvalidSeedsAndExponent() {
        BigInteger a = BigInteger.ONE.shiftLeft(170).add(BigInteger.ONE),
                b = a.add(BigInteger.valueOf(600));
        assertThrows(IllegalArgumentException.class,
                () -> RsaAuxiliaryKeyGen.generate(2048, E, a.add(BigInteger.ONE), b, a, b));
        for (BigInteger exponent : new BigInteger[] {
                null,
                BigInteger.valueOf(65535),
                BigInteger.valueOf(65538),
                BigInteger.ONE.shiftLeft(64).add(BigInteger.ONE)
        }) {
            assertThrows(
                    "Invalid exponent: " + exponent,
                    IllegalArgumentException.class,
                    () -> RsaAuxiliaryKeyGen.generate(2048, exponent, a, b, a, b));
        }
        assertThrows(IllegalArgumentException.class,
                () -> RsaAuxiliaryKeyGen.generate(2048, E, a, a, a, b));
        assertThrows(IllegalArgumentException.class,
                () -> RsaAuxiliaryKeyGen.generate(512, E, a, b, a, b));
        assertThrows(IllegalArgumentException.class,
                () -> RsaAuxiliaryKeyGen.generate(2048, E, BigInteger.valueOf(3), b, a, b));
        assertThrows(IllegalArgumentException.class,
                () -> RsaAuxiliaryKeyGen.generateFromSeeds(
                        2048,
                        E,
                        BigInteger.ONE.shiftLeft(1024).subtract(BigInteger.ONE),
                        a,
                        b,
                        BigInteger.ONE.shiftLeft(1023).add(BigInteger.ONE.shiftLeft(1022)),
                        a,
                        b));
    }
}
