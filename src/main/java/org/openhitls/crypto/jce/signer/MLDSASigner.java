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

package org.openhitls.crypto.jce.signer;

import org.openhitls.crypto.core.CryptoConstants;
import org.openhitls.crypto.core.NativeResourceUtil;
import org.openhitls.crypto.core.SensitiveDataUtil;
import org.openhitls.crypto.core.pqc.MLDSAImpl;
import org.openhitls.crypto.jce.interfaces.MLDSAPrivateKey;
import org.openhitls.crypto.jce.interfaces.MLDSAPublicKey;
import org.openhitls.crypto.jce.key.MLDSAPrivateKeyImpl;
import org.openhitls.crypto.jce.key.MLDSAPublicKeyImpl;
import org.openhitls.crypto.jce.spec.MLDSANamedParamSpec;
import org.openhitls.crypto.jce.spec.MLDSAParameterSpec;
import org.openhitls.crypto.jce.spec.MLDSASignatureParameterSpec;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;

public class MLDSASigner extends SignatureSpi {
    private MLDSAImpl mldsaImpl;
    private byte[] buffer;
    private final SignatureState state = new SignatureState();
    private final int hashAlgorithm;
    private final boolean defaultPreHash;
    private final String requiredParameterSet;
    private MLDSASignatureParameterSpec signParams;

    public MLDSASigner(String algorithm) {
        this(algorithm, true, null);
    }

    private MLDSASigner(String algorithm, boolean defaultPreHash, String requiredParameterSet) {
        this(getHashAlgorithm(algorithm), defaultPreHash, requiredParameterSet);
    }

    private MLDSASigner(int hashAlgorithm, boolean defaultPreHash, String requiredParameterSet) {
        this.hashAlgorithm = hashAlgorithm;
        this.defaultPreHash = defaultPreHash;
        this.requiredParameterSet = requiredParameterSet;
    }

    public static final class MLDSA extends MLDSASigner {
        public MLDSA() {
            super(CryptoConstants.HASH_ALG_NONE, false, null);
        }
    }

    public static final class MLDSA44 extends MLDSASigner {
        public MLDSA44() {
            super(CryptoConstants.HASH_ALG_NONE, false, "ML-DSA-44");
        }
    }

    public static final class MLDSA65 extends MLDSASigner {
        public MLDSA65() {
            super(CryptoConstants.HASH_ALG_NONE, false, "ML-DSA-65");
        }
    }

    public static final class MLDSA87 extends MLDSASigner {
        public MLDSA87() {
            super(CryptoConstants.HASH_ALG_NONE, false, "ML-DSA-87");
        }
    }

    public static final class HashMLDSA extends MLDSASigner {
        public HashMLDSA() {
            super("SHA512", true, null);
        }
    }

    public static final class MLDSA44withSHA512 extends MLDSASigner {
        public MLDSA44withSHA512() {
            super("SHA512", true, "ML-DSA-44");
        }
    }

    public static final class MLDSA65withSHA512 extends MLDSASigner {
        public MLDSA65withSHA512() {
            super("SHA512", true, "ML-DSA-65");
        }
    }

    public static final class MLDSA87withSHA512 extends MLDSASigner {
        public MLDSA87withSHA512() {
            super("SHA512", true, "ML-DSA-87");
        }
    }

    public static final class SM3withMLDSA extends MLDSASigner {
        public SM3withMLDSA() {
            super("SM3");
        }
    }

    public static final class SHA256withMLDSA extends MLDSASigner {
        public SHA256withMLDSA() {
            super("SHA256");
        }
    }

    public static final class SHA384withMLDSA extends MLDSASigner {
        public SHA384withMLDSA() {
            super("SHA384");
        }
    }

    public static final class SHA512withMLDSA extends MLDSASigner {
        public SHA512withMLDSA() {
            super("SHA512");
        }
    }

    @Override
    protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
        if (!(publicKey instanceof MLDSAPublicKey)) {
            throw new InvalidKeyException("Key must be an instance of MLDSAPublicKey");
        }
        try {
            MLDSAPublicKeyImpl mldsaPublicKey = (MLDSAPublicKeyImpl) publicKey;
            MLDSAParameterSpec params = mldsaPublicKey.getParams();
            if (!(params instanceof MLDSANamedParamSpec)) {
                throw new InvalidKeyException("Key parameters must be an instance of MLDSANamedParamSpec");
            }
            String parameterSetName = ((MLDSANamedParamSpec) params).getName();
            validateParameterSet(parameterSetName);
            if (signParams == null) {
                signParams = defaultSignParams();
            }

            byte[] publicKeyEncoded = mldsaPublicKey.getEncoded();
            MLDSAImpl newImpl = null;
            try {
                newImpl = new MLDSAImpl(parameterSetName, hashAlgorithm, publicKeyEncoded, null);
                commitImpl(newImpl, false);
                newImpl = null;
            } catch (InvalidKeyException | RuntimeException e) {
                NativeResourceUtil.closeSuppressing(newImpl, e);
                throw e;
            }
        } catch (InvalidKeyException e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidKeyException("Failed to initialize MLDSA: " + e.getMessage(), e);
        }
    }

    @Override
    protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
        engineInitSign(privateKey, null);
    }

    @Override
    protected void engineInitSign(PrivateKey privateKey, SecureRandom random) throws InvalidKeyException {
        if (!(privateKey instanceof MLDSAPrivateKey)) {
            throw new InvalidKeyException("Key must be an instance of MLDSAPrivateKey");
        }
        try {
            MLDSAPrivateKeyImpl mldsaPrivateKey = (MLDSAPrivateKeyImpl) privateKey;
            MLDSAParameterSpec params = mldsaPrivateKey.getParams();
            if (!(params instanceof MLDSANamedParamSpec)) {
                throw new InvalidKeyException("Key parameters must be an instance of MLDSANamedParamSpec");
            }
            String parameterSetName = ((MLDSANamedParamSpec) params).getName();
            validateParameterSet(parameterSetName);
            if (signParams == null) {
                signParams = defaultSignParams();
            }

            byte[] privateKeyEncoded = null;
            MLDSAImpl newImpl = null;
            try {
                privateKeyEncoded = mldsaPrivateKey.getEncoded();
                newImpl = new MLDSAImpl(parameterSetName, hashAlgorithm, null, privateKeyEncoded);
                commitImpl(newImpl, true);
                newImpl = null;
            } catch (InvalidKeyException | RuntimeException e) {
                NativeResourceUtil.closeSuppressing(newImpl, e);
                throw e;
            } finally {
                SensitiveDataUtil.clear(privateKeyEncoded);
            }
        } catch (InvalidKeyException e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidKeyException("Failed to initialize MLDSA: " + e.getMessage(), e);
        }
    }

    @Override
    protected void engineUpdate(byte b) throws SignatureException {
        engineUpdate(new byte[]{b}, 0, 1);
    }

    @Override
    protected void engineUpdate(byte[] b, int off, int len) throws SignatureException {
        state.ensureReadyForUpdate("MLDSA");
        buffer = SignerBuffer.append(buffer, b, off, len);
    }

    @Override
    protected byte[] engineSign() throws SignatureException {
        state.ensureSigning("MLDSA");
        try {
            return mldsaImpl.signData(buffer == null ? new byte[0] : buffer, signParams);
        } catch (Exception e) {
            throw new SignatureException("Sign failed: " + e.getMessage(), e);
        } finally {
            clearBuffer();
        }
    }

    @Override
    protected boolean engineVerify(byte[] sigBytes) throws SignatureException {
        state.ensureVerification("MLDSA");
        try {
            return mldsaImpl.verifySignature(buffer == null ? new byte[0] : buffer, sigBytes, signParams);
        } catch (Exception e) {
            throw new SignatureException("Verify failed: " + e.getMessage(), e);
        } finally {
            clearBuffer();
        }
    }

    private void clearBuffer() {
        buffer = SignerBuffer.clear(buffer);
    }

    private void commitImpl(MLDSAImpl newImpl, boolean signing) throws InvalidKeyException {
        mldsaImpl = NativeResourceUtil.replaceAfterClosing(mldsaImpl, newImpl,
                failure -> new InvalidKeyException("Failed to close previous MLDSA context", failure));
        if (signing) {
            state.activateSigning(this::clearBuffer);
        } else {
            state.activateVerification(this::clearBuffer);
        }
    }

    @Override
    protected void engineSetParameter(String param, Object value) throws InvalidParameterException {
        throw new InvalidParameterException("Has been deprecated");
    }

    @Override
    protected void engineSetParameter(AlgorithmParameterSpec params)
            throws InvalidAlgorithmParameterException {
        if (params == null) {
            signParams = defaultSignParams();
        } else if (params instanceof MLDSASignatureParameterSpec) {
            MLDSASignatureParameterSpec mldsaParams = (MLDSASignatureParameterSpec) params;
            validateSignatureParameters(mldsaParams);
            signParams = mldsaParams;
        } else {
            throw new InvalidAlgorithmParameterException("Unsupported signatureParameter type");
        }
    }

    @Override
    protected Object engineGetParameter(String param) throws InvalidParameterException {
        throw new InvalidParameterException("MLDSA not support get parameter");
    }

    private MLDSASignatureParameterSpec defaultSignParams() {
        return new MLDSASignatureParameterSpec(false, defaultPreHash, false, false, null);
    }

    private void validateSignatureParameters(MLDSASignatureParameterSpec params)
            throws InvalidAlgorithmParameterException {
        if (params.isEncodeFlag()) {
            throw new InvalidAlgorithmParameterException(
                    "ML-DSA encodeFlag is not supported by current native provider");
        }
        if (params.isExternalMuFlag()) {
            throw new InvalidAlgorithmParameterException(
                    "ML-DSA external mu mode is not supported by JCA Signature algorithms");
        }
        if (params.isPreHash() != defaultPreHash) {
            throw new InvalidAlgorithmParameterException(defaultPreHash
                    ? "HashML-DSA algorithms require pre-hash mode"
                    : "ML-DSA algorithms require pure mode");
        }
    }

    private void validateParameterSet(String parameterSetName) throws InvalidKeyException {
        if (!parameterSetName.matches("ML-DSA-(44|65|87)")) {
            throw new InvalidKeyException("Unsupported ML-DSA parameter set:" + parameterSetName);
        }
        if (requiredParameterSet != null && !requiredParameterSet.equals(parameterSetName)) {
            throw new InvalidKeyException("Signature algorithm requires " + requiredParameterSet
                    + " key, but got " + parameterSetName);
        }
    }

    private static int getHashAlgorithm(String algorithm) {
        switch (algorithm) {
            case "SM3":
                return CryptoConstants.HASH_ALG_SM3;
            case "SHA256":
                return CryptoConstants.HASH_ALG_SHA256;
            case "SHA384":
                return CryptoConstants.HASH_ALG_SHA384;
            case "SHA512":
                return CryptoConstants.HASH_ALG_SHA512;
            default:
                throw new IllegalArgumentException("Unsupported hash algorithm: " + algorithm);
        }
    }
}
