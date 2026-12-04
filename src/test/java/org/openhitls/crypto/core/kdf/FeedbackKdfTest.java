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

package org.openhitls.crypto.core.kdf;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.fail;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.jce.mac.HMAC;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class FeedbackKdfTest extends BaseTest {
    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static String hex(byte[] a) {
        StringBuilder s = new StringBuilder();
        for (byte b : a) s.append(String.format("%02x", b & 255));
        return s.toString();
    }

    private static Provider getReferenceMacProvider() {
        for (Provider provider : Security.getProviders()) {
            if (!HiTls4jProvider.PROVIDER_NAME.equals(provider.getName())
                    && provider.getService("Mac", "HmacSHA256") != null) {
                return provider;
            }
        }
        throw new IllegalStateException("No reference HmacSHA256 provider available");
    }

    private static Mac mac(boolean nativeMac) throws Exception {
        Mac mac =
                nativeMac
                        ? Mac.getInstance("HMACSHA256", HiTls4jProvider.PROVIDER_NAME)
                        : Mac.getInstance("HmacSHA256", getReferenceMacProvider());
        mac.init(new SecretKeySpec(bytes("key"), mac.getAlgorithm()));
        return mac;
    }

    private static final class FailingHmac extends HMAC {
        private final RuntimeException derivationFailure;
        private final IllegalStateException resetFailure = new IllegalStateException("reset failed");
        private int resets;

        FailingHmac(RuntimeException derivationFailure) {
            super("HMACSHA256", 32);
            this.derivationFailure = derivationFailure;
        }

        @Override
        protected byte[] engineDoFinal() {
            if (derivationFailure != null) throw derivationFailure;
            return super.engineDoFinal();
        }

        @Override
        protected void engineReset() {
            // Mac.doFinal() also resets the MAC when it succeeds.
            if (++resets == (derivationFailure == null ? 3 : 2)) throw resetFailure;
            super.engineReset();
        }
    }

    @Test
    public void testFinalResetFailurePreservesDerivationFailure() throws Exception {
        for (boolean failDerivation : new boolean[] {true, false}) {
            FailingHmac spi = new FailingHmac(failDerivation ? new IllegalStateException("derivation failed") : null);
            Mac mac = new Mac(spi, Security.getProvider(HiTls4jProvider.PROVIDER_NAME), "HMACSHA256") {};
            mac.init(new SecretKeySpec(bytes("key"), mac.getAlgorithm()));
            IllegalStateException failure = assertThrows(IllegalStateException.class,
                    () -> FeedbackKdf.derive(mac, bytes("data"), null, 0, FeedbackKdf.CounterLocation.NONE, 32));
            if (failDerivation) {
                assertSame(spi.derivationFailure, failure);
                assertArrayEquals(new Throwable[] {spi.resetFailure}, failure.getSuppressed());
            } else {
                assertSame(spi.resetFailure, failure);
            }
            assertEquals(failDerivation ? 2 : 3, spi.resets);
        }
    }

    @Test
    public void testIndependentPythonAnswersAndProviderInteroperability() throws Exception {
        String[] answers = {
            "1de398e19c02ff6a7c457c6eade706f3937aea64d31beb9ce11b9a7c4978d8c3081652702a324b2959d17d1cdf",
            "5dfa4642bdeeeac6c2237d02839b33c966a053b108a92c2c35a2840f6820d14135e19e5dcbb62548b48bc4fad8",
            "fea061a426cc63763fe37d0f2ec3d01c5a50eb0b39318946b3a2f0dc589a944a1780b5a8b22101be220d752870",
            "cf1192bf869fa94f8804c0e6bf211d9f40a98778f31ca1677b3042f734f630d6f8d097e72b8f1f219e84f388e7"
        };
        for (boolean nativeMac : new boolean[] {false, true}) {
            for (FeedbackKdf.CounterLocation location : FeedbackKdf.CounterLocation.values()) {
                Mac mac = mac(nativeMac);
                byte[] iv = bytes("iv");
                for (int repeat = 0; repeat < 2; repeat++) {
                    mac.update(bytes("pending input"));
                    assertEquals(
                            answers[location.ordinal()],
                            hex(
                                    FeedbackKdf.derive(
                                            mac,
                                            bytes("fixed"),
                                            iv,
                                            location == FeedbackKdf.CounterLocation.NONE ? 0 : 16,
                                            location,
                                            45)));
                    assertArrayEquals(bytes("iv"), iv);
                    assertArrayEquals(mac(nativeMac).doFinal(), mac.doFinal());
                }
            }
        }
    }

    @Test
    public void testCounterCapacityAndInvalidArguments() throws Exception {
        Mac mac = mac(false);
        FeedbackKdf.CounterLocation location = FeedbackKdf.CounterLocation.BEFORE_FIXED_DATA;
        assertEquals(
                255 * 32, FeedbackKdf.derive(mac, new byte[0], null, 8, location, 255 * 32).length);
        try {
            FeedbackKdf.derive(mac, new byte[0], null, 8, location, 255 * 32 + 1);
            fail();
        } catch (IllegalArgumentException expected) {
        }
        for (int width : new int[] {0, 7, 9, 33}) {
            try {
                FeedbackKdf.derive(mac, new byte[0], null, width, location, 1);
                fail();
            } catch (IllegalArgumentException expected) {
            }
        }
        try {
            FeedbackKdf.derive(mac, new byte[0], null, 32, location, 0);
            fail();
        } catch (IllegalArgumentException expected) {
        }
    }

    @Test
    public void testCounterCarryBeyond255MatchesPython() throws Exception {
        String[] answers = {
            "493ee3ab760b4faf8ebe6a87c4a0b65c917e28a681623bef49354cb293220adb",
            "20f31300f328e924cd1190bdab5c251b0fc241de71f7584564693ebf8244fc1e",
            "1561d6678e5855d76784ada18e014b933500fb879044a788c847da21b37a8526"
        };
        int index = 0;
        for (int width : new int[] {16, 24, 32}) {
            byte[] output =
                    FeedbackKdf.derive(
                            mac(false),
                            bytes("fixed"),
                            null,
                            width,
                            FeedbackKdf.CounterLocation.BEFORE_FIXED_DATA,
                            257 * 32);
            assertEquals(
                    answers[index++],
                    hex(java.security.MessageDigest.getInstance("SHA-256").digest(output)));
        }
    }
}
