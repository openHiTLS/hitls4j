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

import org.openhitls.crypto.core.CryptoNative;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactorySpi;
import javax.crypto.interfaces.PBEKey;
import javax.crypto.spec.PBEKeySpec;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyRep;
import java.security.MessageDigest;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Arrays;
import java.util.Locale;

/**
 * JCA {@link javax.crypto.SecretKeyFactory} implementation for PBKDF2.
 */
public abstract class PBKDF2SecretKeyFactory extends SecretKeyFactorySpi {
    private final String prfAlgorithm;
    private final String algorithm;

    protected PBKDF2SecretKeyFactory(String prfAlgorithm) {
        this.prfAlgorithm = prfAlgorithm;
        this.algorithm = "PBKDF2With" + prfAlgorithm;
    }

    @Override
    protected SecretKey engineGenerateSecret(KeySpec keySpec) throws InvalidKeySpecException {
        if (!(keySpec instanceof PBEKeySpec)) {
            throw new InvalidKeySpecException("Only PBEKeySpec is accepted");
        }

        PBEKeySpec pbeKeySpec = (PBEKeySpec) keySpec;
        char[] password = pbeKeySpec.getPassword();
        if (password == null) {
            password = new char[0];
        }
        byte[] salt = pbeKeySpec.getSalt();
        int iterationCount = pbeKeySpec.getIterationCount();
        int keyLength = pbeKeySpec.getKeyLength();

        if (salt == null) {
            clear(password);
            throw new InvalidKeySpecException("Salt not found");
        }
        if (iterationCount <= 0) {
            clear(password);
            throw new InvalidKeySpecException("Iteration count must be positive");
        }
        if (keyLength <= 0) {
            clear(password);
            throw new InvalidKeySpecException("Key length must be positive");
        }

        byte[] passwordBytes = null;
        byte[] derivedKey = null;
        try {
            passwordBytes = encodePassword(password);
            int keyLengthBytes = keyLength / Byte.SIZE;
            derivedKey = keyLengthBytes == 0
                    ? new byte[0]
                    : deriveKey(passwordBytes, salt, iterationCount, keyLengthBytes);
            return new PBKDF2Key(algorithm, password, salt, iterationCount, derivedKey);
        } catch (RuntimeException e) {
            throw new InvalidKeySpecException("Failed to derive PBKDF2 key", e);
        } finally {
            clear(password);
            clear(salt);
            clear(passwordBytes);
            clear(derivedKey);
        }
    }

    private byte[] deriveKey(byte[] password, byte[] salt, int iterationCount, int keyLength) {
        return CryptoNative.pbkdf2(prfAlgorithm.toUpperCase(Locale.ENGLISH), password,
                salt, iterationCount, keyLength);
    }

    @Override
    protected KeySpec engineGetKeySpec(SecretKey key, Class<?> keySpecClass) throws InvalidKeySpecException {
        if (!(key instanceof PBEKey)) {
            throw new InvalidKeySpecException("Only PBEKey is accepted");
        }
        if (keySpecClass == null || !keySpecClass.isAssignableFrom(PBEKeySpec.class)) {
            throw new InvalidKeySpecException("Only PBEKeySpec is accepted");
        }

        PBEKey pbeKey = (PBEKey) key;
        char[] password = null;
        byte[] salt = null;
        byte[] encoded = null;
        try {
            password = pbeKey.getPassword();
            salt = pbeKey.getSalt();
            encoded = pbeKey.getEncoded();
            if (encoded == null) {
                throw new InvalidKeySpecException("Key encoding is not available");
            }
            return new PBEKeySpec(password, salt, pbeKey.getIterationCount(),
                    encoded.length * Byte.SIZE);
        } finally {
            clear(password);
            clear(salt);
            if (pbeKey instanceof PBKDF2Key) {
                clear(encoded);
            }
        }
    }

    @Override
    protected SecretKey engineTranslateKey(SecretKey key) throws InvalidKeyException {
        if (key == null || !algorithm.equalsIgnoreCase(key.getAlgorithm())
                || !"RAW".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("Only " + algorithm + " keys in RAW format are accepted");
        }
        if (key instanceof PBKDF2Key) {
            if (((PBKDF2Key) key).isDestroyed()) {
                throw new InvalidKeyException("PBKDF2 key has been destroyed");
            }
            return key;
        }
        if (!(key instanceof PBEKey)) {
            throw new InvalidKeyException("Only PBEKey is accepted");
        }

        PBEKey pbeKey = (PBEKey) key;
        char[] password = null;
        byte[] salt = null;
        byte[] encoded = null;
        try {
            password = pbeKey.getPassword();
            if (password == null) {
                password = new char[0];
            }
            salt = pbeKey.getSalt();
            encoded = pbeKey.getEncoded();
            if (encoded == null) {
                throw new InvalidKeyException("Key encoding is not available");
            }
            if (salt == null || salt.length == 0) {
                throw new InvalidKeyException("Salt must not be null or empty");
            }
            int iterationCount = pbeKey.getIterationCount();
            if (iterationCount <= 0) {
                throw new InvalidKeyException("Iteration count must be positive");
            }
            return new PBKDF2Key(algorithm, password, salt, iterationCount, encoded);
        } finally {
            clear(password);
            clear(salt);
        }
    }

    private static byte[] encodePassword(char[] password) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] encoded = new byte[buffer.remaining()];
        buffer.get(encoded);
        if (buffer.hasArray()) {
            clear(buffer.array());
        }
        return encoded;
    }

    private static void clear(byte[] value) {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }

    private static void clear(char[] value) {
        if (value != null) {
            Arrays.fill(value, '\0');
        }
    }

    public static final class HmacSHA1 extends PBKDF2SecretKeyFactory {
        public HmacSHA1() {
            super("HmacSHA1");
        }
    }

    public static final class HmacSHA224 extends PBKDF2SecretKeyFactory {
        public HmacSHA224() {
            super("HmacSHA224");
        }
    }

    public static final class HmacSHA256 extends PBKDF2SecretKeyFactory {
        public HmacSHA256() {
            super("HmacSHA256");
        }
    }

    public static final class HmacSHA384 extends PBKDF2SecretKeyFactory {
        public HmacSHA384() {
            super("HmacSHA384");
        }
    }

    public static final class HmacSHA512 extends PBKDF2SecretKeyFactory {
        public HmacSHA512() {
            super("HmacSHA512");
        }
    }

    public static final class HmacSHA3_224 extends PBKDF2SecretKeyFactory {
        public HmacSHA3_224() {
            super("HmacSHA3-224");
        }
    }

    public static final class HmacSHA3_256 extends PBKDF2SecretKeyFactory {
        public HmacSHA3_256() {
            super("HmacSHA3-256");
        }
    }

    public static final class HmacSHA3_384 extends PBKDF2SecretKeyFactory {
        public HmacSHA3_384() {
            super("HmacSHA3-384");
        }
    }

    public static final class HmacSHA3_512 extends PBKDF2SecretKeyFactory {
        public HmacSHA3_512() {
            super("HmacSHA3-512");
        }
    }

    private static final class PBKDF2Key implements PBEKey {
        private static final long serialVersionUID = 1L;

        private final String algorithm;
        private final int iterationCount;
        private char[] password;
        private byte[] salt;
        private byte[] encoded;

        private PBKDF2Key(String algorithm, char[] password, byte[] salt,
                int iterationCount, byte[] encoded) {
            this.algorithm = algorithm;
            this.password = password.clone();
            this.salt = salt.clone();
            this.iterationCount = iterationCount;
            this.encoded = encoded.clone();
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
        public synchronized byte[] getEncoded() {
            checkNotDestroyed();
            return encoded.clone();
        }

        @Override
        public synchronized char[] getPassword() {
            checkNotDestroyed();
            return password.clone();
        }

        @Override
        public synchronized byte[] getSalt() {
            checkNotDestroyed();
            return salt.clone();
        }

        @Override
        public int getIterationCount() {
            return iterationCount;
        }

        @Override
        public synchronized void destroy() {
            if (encoded != null) {
                clear(password);
                clear(salt);
                clear(encoded);
                password = null;
                salt = null;
                encoded = null;
            }
        }

        @Override
        public synchronized boolean isDestroyed() {
            return encoded == null;
        }

        @Override
        public synchronized int hashCode() {
            checkNotDestroyed();
            int keyHash = 0;
            for (int i = 1; i < encoded.length; i++) {
                keyHash += encoded[i] * i;
            }
            return keyHash ^ algorithm.toLowerCase(Locale.ENGLISH).hashCode();
        }

        @Override
        public boolean equals(Object object) {
            if (object == this) {
                return true;
            }
            byte[] currentEncoded;
            synchronized (this) {
                checkNotDestroyed();
                currentEncoded = encoded.clone();
            }

            try {
                if (!(object instanceof SecretKey)) {
                    return false;
                }

                SecretKey other = (SecretKey) object;
                if (!algorithm.equalsIgnoreCase(other.getAlgorithm())
                        || !"RAW".equalsIgnoreCase(other.getFormat())) {
                    return false;
                }
                byte[] otherEncoded = other.getEncoded();
                try {
                    return otherEncoded != null && MessageDigest.isEqual(currentEncoded, otherEncoded);
                } finally {
                    if (other instanceof PBKDF2Key) {
                        clear(otherEncoded);
                    }
                }
            } finally {
                clear(currentEncoded);
            }
        }

        private void checkNotDestroyed() {
            if (encoded == null) {
                throw new IllegalStateException("PBKDF2 key has been destroyed");
            }
        }

        private synchronized Object writeReplace() throws ObjectStreamException {
            checkNotDestroyed();
            return new KeyRep(KeyRep.Type.SECRET, algorithm, "RAW", encoded);
        }

        private void readObject(ObjectInputStream stream) throws IOException, ClassNotFoundException {
            throw new InvalidObjectException("PBKDF2 keys are not directly deserializable");
        }

        @Override
        protected void finalize() throws Throwable {
            try {
                destroy();
            } finally {
                super.finalize();
            }
        }
    }
}
