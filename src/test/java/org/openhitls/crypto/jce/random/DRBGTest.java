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

package org.openhitls.crypto.jce.random;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;
import org.openhitls.crypto.core.random.DRBGImpl;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class DRBGTest extends BaseTest {
    private static final String[] ALGORITHMS = {
        "DRBG",
        "HASH-DRBG-SHA-1",
        "HASH-DRBG-SHA-224",
        "HASH-DRBG-SHA-256",
        "HASH-DRBG-SHA-384",
        "HASH-DRBG-SHA-512",
        "HASH-DRBG-SM3",
        "CTR-DRBG-AES-128",
        "CTR-DRBG-AES-192",
        "CTR-DRBG-AES-256",
        "CTR-DRBG-SM4"
    };

    @Test
    public void testAllRegisteredDrbgAlgorithmsGenerateRandomBytes() throws Exception {
        for (String algorithm : ALGORITHMS) {
            SecureRandom random = SecureRandom.getInstance(
                    algorithm, HiTls4jProvider.PROVIDER_NAME);
            byte[] first = new byte[64];
            byte[] second = new byte[64];
            random.nextBytes(first);
            random.nextBytes(second);

            assertFalse(algorithm + " returned only zero bytes", isAllZero(first));
            assertFalse(algorithm + " repeated its output", Arrays.equals(first, second));
            assertEquals(HiTls4jProvider.PROVIDER_NAME, random.getProvider().getName());
        }
    }

    @Test
    public void testStandardDrbgNameUsesHashSha256Implementation() throws Exception {
        SecureRandom standard = SecureRandom.getInstance("DRBG", HiTls4jProvider.PROVIDER_NAME);
        SecureRandom explicit = SecureRandom.getInstance(
                "HASH-DRBG-SHA-256", HiTls4jProvider.PROVIDER_NAME);

        assertEquals(DRBG.class.getName(),
                standard.getProvider().getService("SecureRandom", "DRBG").getClassName());
        assertEquals(DRBG.HashSHA256.class.getName(), explicit.getProvider()
                .getService("SecureRandom", "HASH-DRBG-SHA-256").getClassName());
    }

    @Test
    public void testNistMechanismAliases() throws Exception {
        String[][] aliases = {
            {"Hash_DRBG", "DRBG"},
            {"Hash_DRBG-SHA-512", "HASH-DRBG-SHA-512"},
            {"Hash_DRBG-SM3", "HASH-DRBG-SM3"},
            {"CTR_DRBG-AES-256", "CTR-DRBG-AES-256"},
            {"CTR_DRBG-SM4", "CTR-DRBG-SM4"}
        };

        for (String[] alias : aliases) {
            SecureRandom random = SecureRandom.getInstance(
                    alias[0], HiTls4jProvider.PROVIDER_NAME);
            assertEquals(alias[0], random.getAlgorithm());
            assertNotNull(random.getProvider().getService("SecureRandom", alias[1]));
            random.nextBytes(new byte[32]);
        }
    }

    @Test
    public void testReseedAndGenerateSeed() throws Exception {
        SecureRandom random = SecureRandom.getInstance("DRBG", HiTls4jProvider.PROVIDER_NAME);
        random.setSeed(new byte[] {1, 2, 3, 4, 5});

        byte[] generatedSeed = random.generateSeed(48);
        assertEquals(48, generatedSeed.length);
        assertFalse(isAllZero(generatedSeed));

        assertArrayEquals(new byte[0], random.generateSeed(0));
        random.setSeed(new byte[0]);
    }

    @Test
    public void testLargeRequestIsSplitAtNativeLimit() throws Exception {
        SecureRandom random = SecureRandom.getInstance("DRBG", HiTls4jProvider.PROVIDER_NAME);
        byte[] output = new byte[65536 + 31];
        random.nextBytes(output);
        assertFalse(isAllZero(output));
    }

    @Test
    public void testGmRequestLimitsAreHandled() throws Exception {
        SecureRandom sm3 = SecureRandom.getInstance(
                "HASH-DRBG-SM3", HiTls4jProvider.PROVIDER_NAME);
        SecureRandom sm4 = SecureRandom.getInstance(
                "CTR-DRBG-SM4", HiTls4jProvider.PROVIDER_NAME);

        byte[] sm3Output = new byte[65];
        byte[] sm4Output = new byte[33];
        sm3.nextBytes(sm3Output);
        sm4.nextBytes(sm4Output);
        assertFalse(isAllZero(sm3Output));
        assertFalse(isAllZero(sm4Output));
    }

    @Test
    public void testServicesAdvertiseThreadSafety() {
        Provider provider = new HiTls4jProvider();
        for (String algorithm : ALGORITHMS) {
            Provider.Service service = provider.getService("SecureRandom", algorithm);
            assertNotNull(service);
            assertEquals("true", service.getAttribute("ThreadSafe"));
        }
    }

    @Test
    public void testSharedDrbgSupportsConcurrentCalls() throws Exception {
        final SecureRandom random = SecureRandom.getInstance(
                "DRBG", HiTls4jProvider.PROVIDER_NAME);
        final int threadCount = 8;
        final CountDownLatch start = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(threadCount);
        final AtomicReference<Throwable> failure = new AtomicReference<>();

        for (int i = 0; i < threadCount; i++) {
            Thread thread = new Thread(() -> {
                try {
                    start.await();
                    for (int request = 0; request < 100; request++) {
                        random.nextBytes(new byte[32]);
                    }
                } catch (Throwable throwable) {
                    failure.compareAndSet(null, throwable);
                } finally {
                    done.countDown();
                }
            }, "drbg-concurrency-" + i);
            thread.start();
        }

        start.countDown();
        assertTrue("Concurrent DRBG calls timed out", done.await(10, TimeUnit.SECONDS));
        if (failure.get() != null) {
            throw new AssertionError("Concurrent DRBG call failed", failure.get());
        }
    }

    @Test
    public void testDeserializationReinstantiatesNativeState() throws Exception {
        SecureRandom original = SecureRandom.getInstance(
                "CTR-DRBG-AES-256", HiTls4jProvider.PROVIDER_NAME);
        original.nextBytes(new byte[16]);

        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        ObjectOutputStream output = new ObjectOutputStream(encoded);
        output.writeObject(original);
        output.close();

        ObjectInputStream input = new ObjectInputStream(
                new ByteArrayInputStream(encoded.toByteArray()));
        SecureRandom restored = (SecureRandom) input.readObject();
        input.close();

        byte[] bytes = new byte[32];
        restored.nextBytes(bytes);
        assertFalse(isAllZero(bytes));
        assertEquals(HiTls4jProvider.PROVIDER_NAME, restored.getProvider().getName());
    }

    @Test
    public void testCoreDrbgRejectsUseAfterClose() {
        DRBGImpl drbg = new DRBGImpl("HASH-DRBG-SHA-256");
        drbg.close();

        try {
            drbg.nextBytes(new byte[16]);
            fail("Expected generation after close to fail");
        } catch (IllegalStateException expected) {
            assertEquals("Native resource has been closed", expected.getMessage());
        }

        try {
            drbg.reseed(new byte[] {1});
            fail("Expected reseed after close to fail");
        } catch (IllegalStateException expected) {
            assertEquals("Native resource has been closed", expected.getMessage());
        }
    }

    private static boolean isAllZero(byte[] bytes) {
        for (byte value : bytes) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }
}
