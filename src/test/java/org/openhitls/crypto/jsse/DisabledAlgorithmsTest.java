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

package org.openhitls.crypto.jsse;

import java.security.AlgorithmConstraints;
import java.security.AlgorithmParameters;
import java.security.CryptoPrimitive;
import java.security.Provider;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.InvalidParameterSpecException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;

import javax.net.ssl.SSLContext;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import org.junit.Test;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.jce.param.ECParameters;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.util.ECCurveRegistry;

public class DisabledAlgorithmsTest extends BaseTest {
    @Test
    public void quotesEncloseTheWholeProperty() {
        DisabledAlgorithms.Parsed policy = DisabledAlgorithms.parse(" \"TLSv1.2, RC4, TLS_RSA_*\" ");
        assertTrue(policy.disables("TLSv1.2"));
        assertTrue(policy.disablesSuite("TLS_RSA_WITH_AES_128_GCM_SHA256"));
        assertFalse(DisabledAlgorithms.parse("\"SSLv3, RSA keySize < 2048\"").permitsKey("RSA", 1024));
        assertThrows(IllegalArgumentException.class, () -> DisabledAlgorithms.parse("\"RSA keySize < bad\""));
    }

    private static ECParameterSpec curve(String name) throws Exception {
        AlgorithmParameters ec = AlgorithmParameters.getInstance("EC", "SunEC");
        ec.init(new ECGenParameterSpec(name));
        return ec.getParameterSpec(ECParameterSpec.class);
    }

    @Test
    public void includedCurvesAcceptQuotesAndMixedCase() throws Exception {
        DisabledAlgorithms.Parsed included = DisabledAlgorithms.parse("\"include jdk.disabled.namedCurves\"",
            "\"SECP256K1, x9.62 PRIME192V2, BRAINPOOLP256R1\"");
        for (String name : new String[] {"secp256k1", "X9.62 prime192v2", "brainpoolP256r1"}) {
            ECParameterSpec spec = curve(name);
            assertFalse(name, included.permitsCurve(spec));
            assertFalse(name, DisabledAlgorithms.parse(name.toUpperCase(Locale.ROOT)).permitsCurve(spec));
        }
        assertTrue(included.permitsCurve(curve("secp256r1")));
    }

    @Test
    public void rsaSha224AliasesRespectTheSignatureScope() throws Exception {
        for (String name : new String[] {"rsa_sha224", "rsa_pkcs1_sha224"}) {
            for (String scope : new String[] {"", " usage HandshakeSignature", " usage CertificateSignature"}) {
                HiTlsSignatureScheme.Selection schemes = DisabledAlgorithms.parse(name + scope).signatureSchemes(null);
                String[] handshake = schemes.handshakeSchemes();
                assertEquals(name + scope, scope.contains("Certificate"),
                    handshake == null || Arrays.asList(handshake).contains("rsa_pkcs1_sha224"));
                assertEquals(name + scope, scope.contains("Handshake"),
                    Arrays.asList(schemes.certificateAlgorithms()).contains("SHA224withRSA"));
            }
        }
    }

    @Test
    public void sm2NamesApplyToGroupsSignaturesAndCertificateKeys() throws Exception {
        for (String name : new String[] {"curveSM2", "SM2P256V1"}) {
            DisabledAlgorithms.Parsed policy = DisabledAlgorithms.parse(name);
            assertTrue(policy.disables("curveSM2"));
            assertFalse(policy.permitsCurve(ECCurveRegistry.getNamedCurve("sm2p256v1")));
            assertFalse(policy.permitsSigningCurve("curveSM2"));
            assertFalse(Arrays.asList(policy.signatureSchemes(null).handshakeSchemes()).contains("sm2_sm3"));
            assertTrue(policy.permitsSigningCurve("secp256r1"));
        }
    }

    @Test
    public void signingCurveSizesRespectTheDateAndIncludeSm2() {
        for (String curve : new String[] {"secp256r1", "curveSM2"}) {
            assertFalse(DisabledAlgorithms.parse("EC keySize < 384").permitsSigningCurve(curve));
            assertFalse(DisabledAlgorithms.parse("EC keySize < 384 & denyAfter 2000-01-01").permitsSigningCurve(curve));
            assertTrue(DisabledAlgorithms.parse("EC keySize < 384 & denyAfter 2099-01-01").permitsSigningCurve(curve));
        }
        assertTrue(DisabledAlgorithms.parse("EC keySize < 384 & denyAfter 2000-01-01")
            .permitsSigningCurve("secp384r1"));
    }

    public static final class FaultyParameters extends ECParameters {
        @Override
        protected void engineInit(AlgorithmParameterSpec spec) {
            if ("SSLv3".equals(((ECGenParameterSpec) spec).getName())) {
                throw new IllegalArgumentException();
            }
            throw new NoClassDefFoundError();
        }
    }

    @Test
    public void aFaultyEcProviderDoesNotPreventPolicyLookup() throws Exception {
        DisabledAlgorithms.currentParsed();
        Provider faulty = new Provider("FaultyEC", 1.0, "Test provider") {};
        faulty.put("AlgorithmParameters.EC", FaultyParameters.class.getName());
        assertEquals(1, Security.insertProviderAt(faulty, 1));
        try {
            assertTrue(DisabledAlgorithms.parse("SSLv3").disables("SSLv3"));
            assertFalse(DisabledAlgorithms.parse("secp256k1").permitsCurve(curve("secp256k1")));
            assertFalse(HiTlsNamedGroup.permitsCurve(MINIMUM_384, "brainpoolP256r1"));
        } finally {
            Security.removeProvider(faulty.getName());
        }
    }

    private static final AlgorithmConstraints MINIMUM_384 = new HiTlsEngineTest.RejectAlgorithms() {
        @Override
        public boolean permits(Set<CryptoPrimitive> primitives, String algorithm, AlgorithmParameters parameters) {
            if (!"EC".equals(algorithm) || parameters == null) {
                return true;
            }
            try {
                return parameters.getParameterSpec(ECParameterSpec.class).getCurve().getField().getFieldSize() >= 384;
            } catch (InvalidParameterSpecException e) {
                throw new AssertionError(e);
            }
        }
    };

    @Test
    public void sm2ParametersDoNotRequireGlobalRegistration() throws Exception {
        Provider provider = Security.getProvider(HiTls4jProvider.PROVIDER_NAME);
        int position = Arrays.asList(Security.getProviders()).indexOf(provider) + 1;
        Security.removeProvider(provider.getName());
        try {
            SSLContext context = SSLContext.getInstance("TLS", provider);
            context.init(null, null, null);
            assertFalse(HiTlsNamedGroup.permitsCurve(MINIMUM_384, "curveSM2"));
        } finally {
            Security.insertProviderAt(provider, position);
        }
    }

    @Test
    public void ecConstraintsReceiveParametersAcrossProviders() throws Exception {
        Provider first = new Provider("LimitedEC", 1.0, "Test provider") {};
        first.put("AlgorithmParameters.EC", ECParameters.class.getName());
        assertEquals(1, Security.insertProviderAt(first, 1));
        try {
            assertFalse(HiTlsNamedGroup.permitsCurve(MINIMUM_384, "brainpoolP256r1"));
            assertTrue(HiTlsNamedGroup.permitsCurve(MINIMUM_384, "brainpoolP384r1"));
        } finally {
            Security.removeProvider(first.getName());
        }
        assertFalse(HiTlsNamedGroup.permitsCurve(MINIMUM_384, "curveSM2"));
        assertTrue(HiTlsNamedGroup.permitsCurve(MINIMUM_384, "secp384r1"));
        String[] allowed = DisabledAlgorithms.parse("").signatureSchemes(MINIMUM_384).handshakeSchemes();
        assertFalse(Arrays.asList(allowed).contains("sm2_sm3"));
        assertTrue(Arrays.asList(allowed).contains("ecdsa_secp384r1_sha384"));
    }
}
