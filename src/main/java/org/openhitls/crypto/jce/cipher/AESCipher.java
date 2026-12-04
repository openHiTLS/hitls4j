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

import java.security.InvalidKeyException;
import java.security.InvalidAlgorithmParameterException;
import java.security.Key;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.IvParameterSpec;

public class AESCipher extends AbstractBlockCipher {
    private static final int MAX_XTS_BYTES = 16 * 1024 * 1024;
    private static final byte[] EMPTY_INPUT = new byte[0];
    private byte[] xtsInput = EMPTY_INPUT;
    private int xtsLength;
    
    @Override
    public String getAlgorithmName() {
        return "AES";
    }
    
    @Override
    public void validateKeySize(byte[] keyBytes) throws InvalidKeyException {
        if ("XTS".equals(mode)) {
            if (keyBytes == null || (keyBytes.length != 32 && keyBytes.length != 64)) {
                throw new InvalidKeyException("AES-XTS requires two 16-byte or two 32-byte keys");
            }
            return;
        }
        if (keyBytes == null || (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32)) {
            throw new InvalidKeyException("Key must be 16, 24 or 32 bytes");
        }
    }
    
    @Override
    public String[] getSupportedModes() {
        return new String[]{"ECB", "CBC", "CTR", "CFB", "OFB", "GCM", "XTS"};
    }

    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        if ("XTS".equals(mode) && !(params instanceof IvParameterSpec)) {
            throw new InvalidAlgorithmParameterException("AES-XTS requires a 16-byte tweak in IvParameterSpec");
        }
        super.engineInit(opmode, key, params, random);
        clearXtsInput();
    }

    @Override
    protected int engineGetOutputSize(int inputLen) {
        if (!"XTS".equals(mode)) {
            return super.engineGetOutputSize(inputLen);
        }
        if (inputLen < 0 || inputLen > MAX_XTS_BYTES - xtsLength) {
            throw new IllegalArgumentException("AES-XTS data unit exceeds 2^20 blocks");
        }
        return xtsLength + inputLen;
    }

    private int checkXtsInput(byte[] input, int offset, int length) {
        if (!initialized) {
            throw new IllegalStateException("Cipher not initialized");
        }
        if (offset < 0 || length < 0 || (input == null ? offset != 0 || length != 0
                : offset > input.length - length)) {
            throw new IllegalArgumentException("Invalid input offset or length");
        }
        return engineGetOutputSize(length);
    }

    private void appendXtsInput(byte[] input, int offset, int length) {
        int total = xtsLength + length;
        if (total > xtsInput.length) {
            byte[] expanded = Arrays.copyOf(xtsInput,
                    Math.max(total, Math.min(MAX_XTS_BYTES, Math.max(32, xtsInput.length * 2))));
            Arrays.fill(xtsInput, (byte) 0);
            xtsInput = expanded;
        }
        if (length > 0) {
            System.arraycopy(input, offset, xtsInput, xtsLength, length);
        }
        xtsLength = total;
    }

    private void clearXtsInput() {
        Arrays.fill(xtsInput, 0, xtsLength, (byte) 0);
        xtsInput = EMPTY_INPUT;
        xtsLength = 0;
    }

    @Override
    protected byte[] engineUpdate(byte[] input, int offset, int length) {
        if (!"XTS".equals(mode)) {
            return super.engineUpdate(input, offset, length);
        }
        checkXtsInput(input, offset, length);
        // openHiTLS processes an entire AES-XTS data unit in a single Update.
        appendXtsInput(input, offset, length);
        return null;
    }

    @Override
    protected int engineUpdate(byte[] input, int offset, int length, byte[] output, int outputOffset)
            throws ShortBufferException {
        if (!"XTS".equals(mode)) {
            return super.engineUpdate(input, offset, length, output, outputOffset);
        }
        checkOutput(output, outputOffset, 0);
        engineUpdate(input, offset, length);
        return 0;
    }

    @Override
    protected byte[] engineDoFinal(byte[] input, int offset, int length)
            throws IllegalBlockSizeException, BadPaddingException {
        if (!"XTS".equals(mode)) {
            return super.engineDoFinal(input, offset, length);
        }
        int total = checkXtsInput(input, offset, length);
        return doFinalXts(input, offset, length, total);
    }

    private byte[] doFinalXts(byte[] input, int offset, int length, int total)
            throws IllegalBlockSizeException, BadPaddingException {
        try {
            if (total < 16) {
                throw new IllegalBlockSizeException("AES-XTS data unit must contain at least 16 bytes");
            }
            if (xtsLength == 0) {
                return super.engineDoFinal(input, offset, length);
            }
            appendXtsInput(input, offset, length);
            return super.engineDoFinal(xtsInput, 0, xtsLength);
        } finally {
            clearXtsInput();
        }
    }

    @Override
    protected int engineDoFinal(byte[] input, int offset, int length, byte[] output, int outputOffset)
            throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
        if (!"XTS".equals(mode)) {
            return super.engineDoFinal(input, offset, length, output, outputOffset);
        }
        int total = checkXtsInput(input, offset, length);
        checkOutput(output, outputOffset, total);
        byte[] result = doFinalXts(input, offset, length, total);
        try {
            System.arraycopy(result, 0, output, outputOffset, result.length);
            return result.length;
        } finally {
            Arrays.fill(result, (byte) 0);
        }
    }

    private static void checkOutput(byte[] output, int offset, int length) throws ShortBufferException {
        if (output == null || offset < 0 || offset > output.length || length > output.length - offset) {
            throw new ShortBufferException("Output buffer too small");
        }
    }
}
