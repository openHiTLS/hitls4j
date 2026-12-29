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

import java.io.IOError;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.ServiceConfigurationError;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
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
    public void workerDoesNotInheritApplicationState() throws Exception {
        InheritableThreadLocal<Object> local = new InheritableThreadLocal<>();
        local.set(this);
        try {
            AtomicReference<Object> seen = new AtomicReference<>(this);
            Thread worker = NativeCleanup.newWorker(() -> seen.set(local.get()));
            worker.start();
            worker.join(5000);
            assertFalse(worker.isAlive());
            assertNull(seen.get());
            assertSame(this, local.get());
        } finally {
            local.remove();
        }
    }

    @Test
    public void workerCreationPreservesThreadConstructorErrors() throws Exception {
        InternalError failure = new InternalError("parent class loader");
        AtomicBoolean queried = new AtomicBoolean();
        FutureTask<Thread> creation = new FutureTask<>(() -> NativeCleanup.newWorker(() -> {}));
        Thread parent = new Thread(creation) {
            @Override
            public ClassLoader getContextClassLoader() {
                if (Thread.currentThread() != this) {
                    return super.getContextClassLoader();
                }
                queried.set(true);
                throw failure;
            }
        };
        parent.start();
        try {
            Thread worker = creation.get(5, TimeUnit.SECONDS);
            // Newer JDKs skip the parent's loader when inheritance is disabled.
            assertFalse(queried.get());
            assertNull(worker.getContextClassLoader());
        } catch (ExecutionException e) {
            assertSame(failure, e.getCause());
        }
    }

    @Test
    public void fallbackDrainsOutsideRegistration() {
        NativeCleanup.Worker worker = new NativeCleanup.Worker(task -> {
            throw new SecurityException("worker unavailable");
        });
        Object first = new Object();
        Object second = new Object();
        List<Long> freed = new CopyOnWriteArrayList<>();
        AtomicBoolean locked = new AtomicBoolean();
        NativeCleanup.Registration one = worker.register(this, 1, handle -> {
            locked.set(Thread.holdsLock(first) && !Thread.holdsLock(second));
            freed.add(handle);
        }, first);
        assertTrue(one.enqueue());
        synchronized (second) {
            NativeCleanup.Registration cancelled = worker.register(this, 2, freed::add, second);
            cancelled.cancel();
            assertTrue(cancelled.enqueue());
            assertTrue(worker.register(this, 3, handle -> {
                throw new IllegalStateException();
            }, second).enqueue());
            assertTrue(freed.isEmpty());
        }
        worker.retry();
        assertEquals(Arrays.asList(1L), freed);
        assertTrue(locked.get());
    }

    @Test
    public void firstStartIgnoresReentrantRetry() {
        checkReentrantRetry(1);
    }

    @Test
    public void restartIgnoresReentrantRetry() {
        checkReentrantRetry(2);
    }

    private void checkReentrantRetry(int reenterOn) {
        AtomicReference<NativeCleanup.Worker> current = new AtomicReference<>();
        AtomicInteger attempts = new AtomicInteger();
        AtomicBoolean freed = new AtomicBoolean();
        AtomicBoolean drainedDuringStart = new AtomicBoolean();
        NativeCleanup.Worker worker = new NativeCleanup.Worker(task -> {
            if (attempts.incrementAndGet() == reenterOn) {
                current.get().retry();
                drainedDuringStart.set(freed.get());
            }
            return null;
        });
        current.set(worker);
        NativeCleanup.Registration pending = worker.register(this, 1, handle -> freed.set(true), null);
        assertEquals(1, attempts.get());
        assertTrue(pending.enqueue());
        worker.retry();
        assertEquals(2, attempts.get());
        assertFalse(drainedDuringStart.get());
        assertTrue(freed.get());
    }

    @Test
    public void threadFactoryAssertionFallsBackToCaller() {
        checkThreadFactoryFallback(new AssertionError("childValue failed"));
    }

    @Test
    public void threadFactoryServiceErrorFallsBackToCaller() {
        checkThreadFactoryFallback(new ServiceConfigurationError("provider unavailable"));
    }

    @Test
    public void threadFactoryIoErrorFallsBackToCaller() {
        checkThreadFactoryFallback(new IOError(new IOException("read failed")));
    }

    private void checkThreadFactoryFallback(Error failure) {
        NativeCleanup.Worker worker = new NativeCleanup.Worker(task -> {
            throw failure;
        });
        AtomicInteger freed = new AtomicInteger();
        NativeCleanup.Registration pending = worker.register(this, 1, handle -> freed.incrementAndGet(), null);
        assertTrue(pending.enqueue());
        assertEquals(0, freed.get());
        worker.retry();
        assertEquals(1, freed.get());
        worker.retry();
        assertEquals(1, freed.get());
    }

    @Test
    @SuppressWarnings("removal")
    public void threadFactoryPropagatesFatalErrors() {
        for (Error failure : new Error[] {new ThreadDeath(), new InternalError()}) {
            NativeCleanup.Worker worker = new NativeCleanup.Worker(task -> {
                throw failure;
            });
            assertSame(failure, assertThrows(Error.class, () -> worker.register(this, 0, ignored -> {}, null)));
            assertSame(failure, assertThrows(Error.class, worker::retry));
        }
    }

    @Test
    public void concurrentRetriesStartOneWorkerAndRecoverAfterExit() throws Exception {
        AtomicInteger starts = new AtomicInteger();
        AtomicReference<Thread> started = new AtomicReference<>();
        CountDownLatch finish = new CountDownLatch(1);
        NativeCleanup.Worker worker = new NativeCleanup.Worker(task -> {
            if (starts.incrementAndGet() == 1) {
                throw new OutOfMemoryError("simulated thread limit");
            }
            Thread thread = new Thread(() -> {
                try {
                    finish.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            started.set(thread);
            return thread;
        });
        worker.register(this, 1, ignored -> {}, null).cancel();
        assertEquals(1, starts.get());
        try {
            Thread retry = new Thread(worker::retry);
            retry.start();
            worker.retry();
            retry.join(5000);
            assertFalse(retry.isAlive());
            assertEquals(2, starts.get());
            assertTrue(started.get().isAlive());
        } finally {
            finish.countDown();
        }
        started.get().join(5000);
        worker.retry();
        assertEquals(3, starts.get());
        started.get().join(5000);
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
