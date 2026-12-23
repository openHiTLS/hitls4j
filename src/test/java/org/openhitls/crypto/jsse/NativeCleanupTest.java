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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.Test;

/**
 * What {@link NativeCleanup} promises about reclaiming native state, beyond the leak itself:
 * a cancelled registration frees nothing, the worker thread belongs to no application and
 * survives an interrupt, and a lock handed over keeps the freeing away from native calls
 * that use the same handle.
 */
public class NativeCleanupTest {
    @Test
    public void freesTheHandleOnceTheOwnerIsGone() throws Exception {
        List<Long> freed = new CopyOnWriteArrayList<>();
        Object owner = new Object();
        NativeCleanup.register(owner, 42, freed::add);
        owner = null;
        assertTrue("the handle was not freed", freeSomething(freed));
        assertEquals(Arrays.asList(42L), freed);
    }

    @Test
    public void aCancelledRegistrationFreesNothing() throws Exception {
        List<Long> freed = new CopyOnWriteArrayList<>();
        Object owner = new Object();
        NativeCleanup.Registration registration = NativeCleanup.register(owner, 42, freed::add);
        registration.cancel();
        owner = null;
        gc();
        assertTrue("a cancelled registration freed its handle", freed.isEmpty());
    }

    @Test
    public void aHandleOfZeroIsNeverFreed() throws Exception {
        List<Long> freed = new CopyOnWriteArrayList<>();
        NativeCleanup.register(new Object(), 0, freed::add);
        gc();
        assertTrue("a registration without a handle freed something", freed.isEmpty());
    }

    @Test
    public void theWorkerThreadBelongsToNoApplication() throws Exception {
        Thread worker = worker();
        assertTrue("the worker must not keep the JVM alive", worker.isDaemon());
        assertNull("the worker must not keep an application class loader alive",
            worker.getContextClassLoader());
        assertNotNull(worker.getThreadGroup());
        ThreadGroup root = worker.getThreadGroup();
        while (root.getParent() != null) {
            root = root.getParent();
        }
        assertSame("the worker must be created in the root thread group",
            root, worker.getThreadGroup());
    }

    @Test
    public void theWorkerThreadSurvivesAnInterrupt() throws Exception {
        Thread worker = worker();
        worker.interrupt();
        // The interrupt is absorbed, not answered: the status is cleared and the thread goes on.
        for (int i = 0; i < 100 && worker.isInterrupted(); i++) {
            Thread.sleep(10);
        }
        assertFalse("the worker kept the interrupt status", worker.isInterrupted());
        assertTrue("the worker must go on waiting", worker.isAlive());
    }

    @Test
    public void aFailingFreeDoesNotStopTheWorker() throws Exception {
        List<Long> freed = new CopyOnWriteArrayList<>();
        NativeCleanup.register(new Object(), 1, handle -> {
            throw new RuntimeException("a failing free must not stop the worker");
        });
        NativeCleanup.register(new Object(), 2, freed::add);
        assertTrue("the worker stopped after a failing free", freeSomething(freed));
        assertEquals(Arrays.asList(2L), freed);
    }

    @Test
    public void theFreeHoldsTheLockOfTheOwner() throws Exception {
        Object lock = new Object();
        AtomicBoolean ranUnderLock = new AtomicBoolean(false);
        CountDownLatch freed = new CountDownLatch(1);
        Object owner = new Object();
        NativeCleanup.register(owner, 42, handle -> {
            ranUnderLock.set(Thread.holdsLock(lock));
            freed.countDown();
        }, lock);
        owner = null;
        gc();
        assertTrue("the handle was not freed", freed.await(10, TimeUnit.SECONDS));
        assertTrue("the free ran without holding the owner's lock", ranUnderLock.get());
    }

    @Test
    public void registeringUnderOneLockDoesNotAcquireAnotherOwnersLock() throws Exception {
        Object first = new Object();
        Object second = new Object();
        CountDownLatch busy = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        CountDownLatch freed = new CountDownLatch(1);
        AtomicBoolean nested = new AtomicBoolean();
        NativeCleanup.Registration pending = NativeCleanup.register(this, 1, handle -> {
            nested.set(Thread.holdsLock(first));
            freed.countDown();
        }, second);

        // Keep the worker busy so the next registration sees a queued handle from another context.
        NativeCleanup.Registration blocker = NativeCleanup.register(this, 2, handle -> {
            busy.countDown();
            try {
                resume.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        try {
            assertTrue(blocker.enqueue());
            assertTrue(busy.await(10, TimeUnit.SECONDS));
            assertTrue(pending.enqueue());
            synchronized (first) {
                NativeCleanup.register(this, 3, ignored -> {}, first).cancel();
            }
        } finally {
            resume.countDown();
        }
        assertTrue(freed.await(10, TimeUnit.SECONDS));
        assertFalse("registration nested the two context locks", nested.get());
    }

    // ---- helpers -----------------------------------------------------------------------------

    private static Thread worker() throws InterruptedException {
        NativeCleanup.register(new Object(), 0, ignored -> {});
        for (int i = 0; i < 100; i++) {
            for (Thread thread : Thread.getAllStackTraces().keySet()) {
                if ("hitls4j-native-cleanup".equals(thread.getName())) {
                    return thread;
                }
            }
            Thread.sleep(10);
        }
        fail("the worker thread was not started");
        return null; // unreachable
    }

    /** Drops unreferenced objects and waits until something has been freed. */
    private static boolean freeSomething(List<Long> freed) throws InterruptedException {
        int before = freed.size();
        for (int i = 0; i < 100 && freed.size() == before; i++) {
            gc();
            Thread.sleep(20);
        }
        return freed.size() > before;
    }

    private static void gc() {
        for (int i = 0; i < 3; i++) {
            System.gc();
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }
}
