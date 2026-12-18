/*
 * Copyright (c) 2026 openHiTLS. All Rights Reserved.
 * Licensed under the Mulan PSL v2. See LICENSE in the project root.
 */
package org.openhitls.crypto.core.asymmetric;

import static org.openhitls.crypto.jce.key.RSAKeyUtil.toUnsignedBytes;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.openhitls.crypto.core.CryptoNative;
import org.openhitls.crypto.core.SensitiveDataUtil;
import org.openhitls.crypto.jce.provider.NativeLoader;

/**
 * Auxiliary-prime RSA generation for ACVP vectors. Requires HITLS_CRYPTO_ACVP_TESTS.
 * Auxiliary seeds must be odd and at least 101 bits. X inputs reserve sufficient
 * space for the native factor search; inputs too near the upper bound are rejected.
 */
public final class RsaAuxiliaryKeyGen {
    private static final BigInteger ONE = BigInteger.ONE;
    private static final SecureRandom RANDOM = new SecureRandom();
    private RsaAuxiliaryKeyGen() { }

    public static final class Result {
        private final BigInteger n, d, e, p, q, dP, dQ, qInv, xP, xQ;
        private Result(byte[][] data, BigInteger xp, BigInteger xq) {
            n = new BigInteger(1,data[0]); d = new BigInteger(1,data[1]); e = new BigInteger(1,data[2]);
            p = new BigInteger(1,data[3]); q = new BigInteger(1,data[4]); dP = new BigInteger(1,data[5]);
            dQ = new BigInteger(1,data[6]); qInv = new BigInteger(1,data[7]); xP = xp; xQ = xq;
        }
        public BigInteger getN() { return n; }
        public BigInteger getD() { return d; }
        public BigInteger getE() { return e; }
        public BigInteger getP() { return p; }
        public BigInteger getQ() { return q; }
        public BigInteger getDP() { return dP; }
        public BigInteger getDQ() { return dQ; }
        public BigInteger getQInv() { return qInv; }
        public BigInteger getXP() { return xP; }
        public BigInteger getXQ() { return xQ; }
    }

    private static void validate(int bits, BigInteger e) {
        if ((bits != 1024 && bits != 2048 && bits != 3072 && bits != 4096) || e == null ||
                e.compareTo(BigInteger.valueOf(65536)) <= 0 || e.bitLength() > 64 || !e.testBit(0)) {
            throw new IllegalArgumentException("Unsupported RSA modulus or exponent");
        }
    }

    private static BigInteger auxiliaryPrime(BigInteger seed, int half) {
        if (seed == null || seed.signum() <= 0 || seed.bitLength() < 101 || !seed.testBit(0) || seed.bitLength() >= half) {
            throw new IllegalArgumentException("Auxiliary seeds must be odd, at least 101 bits, and smaller than a factor");
        }
        return seed.isProbablePrime(128) ? seed : seed.nextProbablePrime();
    }

    private static BigInteger upperBound(int half, BigInteger r1, BigInteger r2) {
        if (r1.equals(r2)) throw new IllegalArgumentException("Auxiliary primes must differ");
        // Reserve room for the native candidate search so supplied X cannot wrap the factor range.
        BigInteger reserve = r1.multiply(r2).shiftLeft(1).multiply(BigInteger.valueOf(20L * half + 1));
        BigInteger bound = ONE.shiftLeft(half).subtract(reserve);
        if (bound.compareTo(BigInteger.valueOf(3).shiftLeft(half - 2)) <= 0) {
            throw new IllegalArgumentException("Auxiliary primes leave insufficient factor search space");
        }
        return bound;
    }

    static BigInteger randomX(int half, BigInteger upper, SecureRandom random) {
        // FIPS 186-5 B.9 step 3: compare squares to avoid rounding the lower bound.
        BigInteger minimumSquare = ONE.shiftLeft(2 * half - 1);
        BigInteger x;
        do {
            x = new BigInteger(half - 1, random).setBit(half - 1);
        } while (x.compareTo(upper) > 0 || x.multiply(x).compareTo(minimumSquare) < 0);
        return x;
    }

    /** Generates and retains Xp/Xq before handing all six seeds to native RSA. */
    public static Result generate(int bits, BigInteger e, BigInteger xp1, BigInteger xp2,
            BigInteger xq1, BigInteger xq2) {
        return generateInternal(bits, e, null, xp1, xp2, null, xq1, xq2);
    }

    /** Replays a complete set of seeds. Inputs and returned integers are unsigned. */
    public static Result generateFromSeeds(int bits, BigInteger e, BigInteger xp, BigInteger xp1,
            BigInteger xp2, BigInteger xq, BigInteger xq1, BigInteger xq2) {
        if (xp == null || xq == null) throw new IllegalArgumentException("Replay requires both Xp and Xq");
        return generateInternal(bits, e, xp, xp1, xp2, xq, xq1, xq2);
    }

    private static Result generateInternal(int bits, BigInteger e, BigInteger xp, BigInteger xp1,
            BigInteger xp2, BigInteger xq, BigInteger xq1, BigInteger xq2) {
        validate(bits, e);
        int half = bits / 2;
        BigInteger r1 = auxiliaryPrime(xp1, half), r2 = auxiliaryPrime(xp2, half);
        BigInteger upperP = upperBound(half, r1, r2);
        BigInteger s1 = auxiliaryPrime(xq1, half), s2 = auxiliaryPrime(xq2, half);
        BigInteger upperQ = upperBound(half, s1, s2);
        if (xp == null) {
            int attempts = 0;
            do {
                if (++attempts > 128) throw new IllegalArgumentException("Cannot generate sufficiently separated Xp and Xq");
                xp = randomX(half, upperP, RANDOM);
                xq = randomX(half, upperQ, RANDOM);
            } while (tooClose(xp, xq, half));
        } else {
            checkX(xp, half, upperP);
            checkX(xq, half, upperQ);
            if (tooClose(xp, xq, half)) throw new IllegalArgumentException("Xp and Xq are too close");
        }
        byte[][] seeds = {
            toUnsignedBytes(xp), toUnsignedBytes(xp1), toUnsignedBytes(xp2),
            toUnsignedBytes(xq), toUnsignedBytes(xq1), toUnsignedBytes(xq2)
        };
        byte[][] data = null;
        try {
            NativeLoader.load();
            data = CryptoNative.rsaGenerateWithAuxiliarySeeds(bits, toUnsignedBytes(e), seeds);
            if (data == null || data.length != 8) throw new IllegalStateException("Incomplete RSA generation result");
            Result result = new Result(data,xp,xq);
            if (tooClose(result.p, result.q, half)) {
                throw new IllegalStateException("RSA factors p and q are too close");
            }
            if (!factorMatches(result.p,xp,r1,r2) || !factorMatches(result.q,xq,s1,s2)) {
                throw new IllegalStateException("RSA ignored auxiliary seeds; enable HITLS_CRYPTO_ACVP_TESTS and use a compatible provider");
            }
            if (result.n.bitLength() != bits || !result.e.equals(e)) {
                throw new IllegalStateException("Inconsistent RSA generation result");
            }
            return result;
        } finally {
            for (byte[] seed : seeds) SensitiveDataUtil.clear(seed);
            if (data != null) {
                for (byte[] part : data) SensitiveDataUtil.clear(part);
            }
        }
    }

    private static boolean tooClose(BigInteger first, BigInteger second, int half) {
        // FIPS 186-5 A.1.6 step 6 requires both differences to strictly exceed the threshold.
        return first.subtract(second).abs().compareTo(ONE.shiftLeft(half - 100)) <= 0;
    }

    private static void checkX(BigInteger x, int half, BigInteger upper) {
        if (x.signum() <= 0 || x.bitLength() != half || x.compareTo(upper) > 0 ||
                x.multiply(x).compareTo(ONE.shiftLeft(2*half-1)) < 0) {
            throw new IllegalArgumentException("X is outside the safe RSA factor search range");
        }
    }
    private static boolean factorMatches(BigInteger p, BigInteger x, BigInteger r1, BigInteger r2) {
        return p.compareTo(x) >= 0 && p.mod(r1.shiftLeft(1)).equals(ONE) && p.mod(r2).equals(r2.subtract(ONE));
    }
}
