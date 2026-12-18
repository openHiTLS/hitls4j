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

package org.openhitls.crypto.core.symmetric;

import java.util.Arrays;

import org.openhitls.crypto.core.CryptoNative;
import org.openhitls.crypto.core.NativeResource;

public class SymmetricCipherImpl extends NativeResource {
    // Operation modes
    public static final int MODE_ENCRYPT = 1;
    public static final int MODE_DECRYPT = 2;

    // Padding constants from crypt_types.h
    public static final int PADDING_NONE = 0;      // CRYPT_PADDING_NONE
    public static final int PADDING_ZEROS = 1;     // CRYPT_PADDING_ZEROS
    public static final int PADDING_ISO7816 = 2;   // CRYPT_PADDING_ISO7816
    public static final int PADDING_X923 = 3;      // CRYPT_PADDING_X923
    public static final int PADDING_PKCS5 = 4;     // CRYPT_PADDING_PKCS5
    public static final int PADDING_PKCS7 = 5;     // CRYPT_PADDING_PKCS7

    private String cipherMode;

    private int tagLength;
    private final boolean aesXts;
    private boolean xtsProcessed;

    public SymmetricCipherImpl(String algorithm, String cipherMode,byte[] key, byte[] iv, int mode) {
        this(algorithm, cipherMode, key, iv, mode, PADDING_NONE);
    }
    
    public SymmetricCipherImpl(String algorithm, String cipherMode, byte[] key, byte[] iv, int mode, int padding) {
        super(initContext(algorithm, cipherMode, key, iv, mode, padding), CryptoNative::symmetricCipherFree);
        this.cipherMode = cipherMode;
        this.aesXts = "AES".equals(algorithm) && "XTS".equals(cipherMode);
    }

    private static long initContext(String algorithm, String cipherMode, byte[] key, byte[] iv, int mode, int padding) {
        if (mode != MODE_ENCRYPT && mode != MODE_DECRYPT) {
            throw new IllegalArgumentException("Mode must be either MODE_ENCRYPT or MODE_DECRYPT");
        }
        if (padding < PADDING_NONE || padding > PADDING_PKCS7) {
            throw new IllegalArgumentException("Invalid padding mode");
        }
        if ("AES".equals(algorithm) && "XTS".equals(cipherMode)) {
            if (key == null || (key.length != 32 && key.length != 64)) {
                throw new IllegalArgumentException("AES-XTS key must be 32 or 64 bytes");
            }
            if (iv == null || iv.length != 16 || padding != PADDING_NONE) {
                throw new IllegalArgumentException("AES-XTS requires a 16-byte tweak and no padding");
            }
        }
        // XTS mode requires a double-length key (32 bytes)
        if ("SM4".equals(algorithm)) {
            if ("XTS".equals(cipherMode)) {
                if (key == null || key.length != 32) {
                    throw new IllegalArgumentException("XTS mode requires a 32-byte key (two 16-byte keys)");
                }
            } else {
                if (key == null || key.length != 16) {
                    throw new IllegalArgumentException("Key must be 16 bytes");
                }
            }
            // IV validation based on mode
            if ("CBC".equals(cipherMode) || "CFB".equals(cipherMode) || "OFB".equals(cipherMode) || "CTR".equals(cipherMode) || "GCM".equals(cipherMode)) {
                if (iv == null || iv.length != 16) {
                    throw new IllegalArgumentException("IV must be 16 bytes for CBC/CFB/OFB/CTR/GCM modes");
                }
            } else if ("XTS".equals(cipherMode)) {  
                if (iv == null || iv.length != 16) {
                    throw new IllegalArgumentException("Tweak value must be 16 bytes for XTS mode");
                }
            }
        }
        long contextPtr = CryptoNative.symmetricCipherInit(algorithm, cipherMode, key, iv, mode);
        // Only ECB/CBC support explicit padding control.
        if ("ECB".equals(cipherMode) || "CBC".equals(cipherMode)) {
            CryptoNative.symmetricCipherSetPadding(contextPtr, padding);
        }
        return contextPtr;
    }

    public byte[] update(byte[] input, int inputOffset, int inputLen) {
        if (input == null) {
            throw new IllegalArgumentException("Input buffer cannot be null");
        }
        if (inputOffset < 0 || inputLen < 0 || inputOffset > input.length ||
                inputLen > input.length - inputOffset) {
            throw new IllegalArgumentException("Invalid input offset or length");
        }
        if (inputLen > Integer.MAX_VALUE - 16) {
            throw new IllegalArgumentException("Input length is too large");
        }
        if (aesXts) {
            if (xtsProcessed) {
                throw new IllegalStateException("AES-XTS requires a new context for each data unit");
            }
            if (inputLen < 16 || inputLen > 16 * 1024 * 1024) {
                throw new IllegalArgumentException("AES-XTS data unit must contain 16 to 16777216 bytes");
            }
        }
        
        // Allocate output buffer for encrypted data
        byte[] output = new byte[inputLen + 16]; // Allow for padding
        int[] outLen = new int[1];
        CryptoNative.symmetricCipherUpdate(nativeContext, input, inputOffset, inputLen, output, 0, outLen);
        if (aesXts) {
            xtsProcessed = true;
        }
        return Arrays.copyOf(output, outLen[0]); // Return only the actual encrypted data
    }

    /**
     * Updates the associated authenticated data (AAD) for GCM mode.
     * Must be called before processing any data if AAD is used.
     *
     * @param aad the additional authenticated data
     */
    public void updateAAD(byte[] aad, int offset, int len) {
        if (aad == null) {
            throw new IllegalArgumentException("AAD data cannot be null");
        }
        if (offset < 0 || len < 0 || offset > aad.length || len > aad.length - offset) {
            throw new IllegalArgumentException("Invalid offset or length");
        }
        if (len == 0) {
            return;
        }
        if (!"GCM".equals(this.cipherMode)) {
            throw new IllegalStateException("AAD can only be used in GCM mode");
        }
        CryptoNative.symmetricCipherSetAAD(nativeContext, aad, offset, len);
    }

    /**
     * Sets the length of the authentication tag for GCM mode.
     * Must be called before encryption if a non-default tag length is desired.
     *
     * @param tagLengthInBytes the tag length in bytes (4-16)
     */
    public void setTagLength(int tagLengthInBytes) {
        if (tagLengthInBytes < 4 || tagLengthInBytes > 16) {
            throw new IllegalArgumentException("Tag length must be between 4 and 16 bytes (32-128 bits)");
        }
        if (!"GCM".equals(this.cipherMode)) {
            throw new IllegalStateException("Tag length can only be set in GCM mode");
        }
        this.tagLength = tagLengthInBytes;
        CryptoNative.symmetricCipherSetTagLen(nativeContext, tagLengthInBytes);
    }

    /**
     * Gets the length of the authentication tag for GCM mode.
     *
     * @return the tag length in bytes (4-16)
     */
    public int getTagLength() {
        if (!this.cipherMode.equalsIgnoreCase("GCM")) {
            throw new IllegalStateException("Tag length can only be set in GCM mode");
        }
        return this.tagLength;
    }

    /**
     * Gets the authentication tag after encryption in GCM mode.
     * Must be called after encryption is complete.
     *
     * @return the authentication tag
     */
    public byte[] getTag() {
        if (!"GCM".equals(this.cipherMode)) {
            throw new IllegalStateException("Authentication tag is only available in GCM mode");
        }
        byte[] tag = new byte[this.tagLength];
        try {
            CryptoNative.symmetricCipherGetTag(nativeContext, tag, this.tagLength);
            return tag;
        } catch (Exception e) {
            System.err.println("[ERROR] Failed to get tag: " + e.getMessage());
            throw e;
        }
    }

    public byte[] doFinal() {
        byte[] finalBlock = CryptoNative.symmetricCipherFinal(nativeContext);
        return finalBlock;
    }
}
