/*
 * Copyright (c) 2026 openHiTLS. All Rights Reserved.
 * Licensed under the Mulan PSL v2. See LICENSE in the project root.
 */
package org.openhitls.crypto.core.kdf;

import java.util.Arrays;
import javax.crypto.Mac;

/** SP800-108 feedback iteration over a caller-initialized JCE MAC. */
public final class FeedbackKdf {
    public enum CounterLocation { NONE, BEFORE_ITERATOR, BEFORE_FIXED_DATA, AFTER_FIXED_DATA }

    private FeedbackKdf() { }

    /**
     * Derives outputLength bytes. The caller owns the initialized MAC, which must
     * not be shared concurrently. Its state is reset before and after derivation.
     * Fixed data is used verbatim; no label, separator or output length is added.
     */
    public static byte[] derive(Mac mac, byte[] fixedData, byte[] iv, int counterBits,
            CounterLocation location, int outputLength) {
        if (mac == null || fixedData == null || location == null || outputLength <= 0) {
            throw new IllegalArgumentException("MAC, fixed data, location and positive output length are required");
        }
        if (location == CounterLocation.NONE ? counterBits != 0
                : counterBits != 8 && counterBits != 16 && counterBits != 24 && counterBits != 32) {
            throw new IllegalArgumentException("Counter width must be 0 without a counter or 8/16/24/32 bits");
        }
        int macLength = mac.getMacLength();
        if (macLength <= 0) {
            throw new IllegalArgumentException("MAC output length must be positive");
        }
        long rounds = ((long) outputLength + macLength - 1) / macLength;
        if (location != CounterLocation.NONE && rounds > (1L << counterBits) - 1) {
            throw new IllegalArgumentException("Derived output exceeds counter capacity");
        }
        byte[] feedback = iv == null ? new byte[0] : iv.clone();
        byte[] counter = new byte[counterBits / 8];
        byte[] output = new byte[outputLength];
        Throwable primaryFailure = null;
        try {
            mac.reset();
            int offset = 0;
            for (long i = 1; i <= rounds; i++) {
                for (int j = 0; j < counter.length; j++) {
                    counter[counter.length - 1 - j] = (byte) (i >>> (j * 8));
                }
                if (location == CounterLocation.BEFORE_ITERATOR) mac.update(counter);
                mac.update(feedback);
                if (location == CounterLocation.BEFORE_FIXED_DATA) mac.update(counter);
                mac.update(fixedData);
                if (location == CounterLocation.AFTER_FIXED_DATA) mac.update(counter);
                byte[] next = mac.doFinal();
                Arrays.fill(feedback, (byte) 0);
                feedback = next;
                int count = Math.min(macLength, outputLength - offset);
                System.arraycopy(feedback, 0, output, offset, count);
                offset += count;
            }
            return output;
        } catch (RuntimeException | Error failure) {
            primaryFailure = failure;
            Arrays.fill(output, (byte) 0);
            throw failure;
        } finally {
            Arrays.fill(feedback, (byte) 0);
            Arrays.fill(counter, (byte) 0);
            try {
                mac.reset();
            } catch (RuntimeException | Error resetFailure) {
                if (primaryFailure == null) {
                    Arrays.fill(output, (byte) 0);
                    throw resetFailure;
                }
                if (primaryFailure != resetFailure) {
                    primaryFailure.addSuppressed(resetFailure);
                }
            }
        }
    }
}
