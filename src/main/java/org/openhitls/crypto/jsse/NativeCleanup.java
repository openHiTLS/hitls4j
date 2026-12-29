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

import java.lang.ref.PhantomReference;
import java.lang.ref.ReferenceQueue;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.security.PrivilegedAction;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongConsumer;

/**
 * Frees native state when the object that owns it has become unreachable, in place of a
 * finalizer: nothing can be resurrected, nothing waits in the finalizer queue, and the thread
 * that does the work is not the one that reported the object's death (JEP 421 deprecates
 * finalization for exactly these reasons).
 *
 * <p>An owner that releases its native state itself — which is the normal course of events —
 * {@link Registration#cancel() cancels} the registration, so what the worker frees is only
 * what the application lost without releasing. The freeing function must not hold a
 * reference to the owner: a registration keeps its owner weakly reachable, and a strong one
 * would keep it alive forever. {@code TlsNative::connFree} and friends have that shape.</p>
 *
 * <p>The daemon worker survives interrupts. New engines retry a failed worker and, if
 * necessary, drain the queue before taking any engine or session lock. A registration may
 * already hold one of those locks, so it must never run another owner's cleanup.</p>
 */
final class NativeCleanup {
    private static final Worker WORKER = new Worker(NativeCleanup::newWorker);

    private NativeCleanup() {
    }

    /**
     * Registers that {@code free} releases {@code handle} once {@code owner} has become
     * unreachable. Not registered for a handle of 0, which stands for "nothing to free".
     */
    static Registration register(Object owner, long handle, LongConsumer free) {
        return register(owner, handle, free, null);
    }

    /**
     * Registers as {@link #register(Object, long, LongConsumer)}, with the monitor the owner
     * holds around its native calls. The queue is drained under it, so a handle is never
     * released while a call that uses it is running. The object must not reference the
     * owner, or the owner would stay reachable forever; a dedicated lock object does.
     */
    static Registration register(Object owner, long handle, LongConsumer free, Object lock) {
        return WORKER.register(owner, handle, free, lock);
    }

    static void prepareWorker() {
        WORKER.startIfNeeded();
    }

    static void drainIfWorkerUnavailable() {
        WORKER.retry();
    }

    // Limit the inherited access control context to the provider, even on the first application call.
    @SuppressWarnings("removal")
    static Thread newWorker(Runnable task) {
        return java.security.AccessController.doPrivileged((PrivilegedAction<Thread>) () -> {
            ThreadGroup root = Thread.currentThread().getThreadGroup();
            while (root.getParent() != null) {
                root = root.getParent();
            }
            try {
                Thread worker = withoutThreadLocals(root, task);
                worker.setDaemon(true);
                worker.setContextClassLoader(null);
                return worker;
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("Cannot create an isolated cleanup thread", e);
            }
        });
    }

    private static Thread withoutThreadLocals(ThreadGroup root, Runnable task) throws ReflectiveOperationException {
        String name = "hitls4j-native-cleanup";
        try {
            return Thread.class.getConstructor(ThreadGroup.class, Runnable.class, String.class, long.class,
                boolean.class).newInstance(root, task, name, 0L, false);
        } catch (InvocationTargetException e) {
            // Let Worker.start() handle constructor errors as it does on Java 8.
            Throwable cause = e.getCause();
            if (cause instanceof Error) {
                throw (Error) cause;
            }
            throw e;
        } catch (NoSuchMethodException e) {
            // Java 8 has no opt-out constructor. Clear only the unstarted child's copy.
            Field locals = Thread.class.getDeclaredField("inheritableThreadLocals");
            locals.setAccessible(true);
            Thread worker = new Thread(root, task, name);
            locals.set(worker, null);
            return worker;
        }
    }

    /** One native handle, freed when the object that owned it is gone. */
    static final class Registration extends PhantomReference<Object> {
        /**
         * The registrations that have not been processed. A phantom reference that nothing
         * points to anymore is not enqueued, so this set is what keeps them working until
         * they have been freed.
         */
        private static final Set<Registration> PENDING =
            Collections.newSetFromMap(new ConcurrentHashMap<>());

        /** The monitor of the owner, under which the handle is freed; may be null. */
        private final Object lock;
        private volatile long handle;
        private volatile LongConsumer free;

        private Registration(Object owner, ReferenceQueue<Object> queue, long handle, LongConsumer free, Object lock) {
            super(owner, queue);
            this.handle = handle;
            this.free = free;
            this.lock = lock;
        }

        /** Stops the worker from freeing state that the owner has already released itself. */
        void cancel() {
            handle = 0;
            free = null;
            PENDING.remove(this);
        }
    }

    static final class Worker {
        private final ReferenceQueue<Object> queue = new ReferenceQueue<>();
        private final ThreadFactory factory;
        private final AtomicBoolean starting = new AtomicBoolean();
        private volatile boolean attempted;
        private volatile Thread thread;

        Worker(ThreadFactory factory) {
            this.factory = factory;
        }

        private void startIfNeeded() {
            if (!attempted) {
                start();
            }
        }

        Registration register(Object owner, long handle, LongConsumer free, Object lock) {
            startIfNeeded();
            Registration registration = new Registration(owner, queue, handle, free, lock);
            if (handle != 0) {
                try {
                    Registration.PENDING.add(registration);
                } catch (RuntimeException | Error e) {
                    // The caller still owns the handle if registration fails.
                    registration.cancel();
                    throw e;
                }
            }
            return registration;
        }

        private boolean running() {
            Thread current = thread;
            return current != null && current.isAlive();
        }

        @SuppressWarnings("removal")
        private boolean start() {
            // Java 8 can reenter retry() from childValue(). Leave startup and fallback to the first caller.
            if (!starting.compareAndSet(false, true)) {
                return true;
            }
            try {
                if (running()) {
                    return true;
                }
                attempted = true;
                Thread worker = factory.newThread(this::drainForever);
                if (worker == null) {
                    return false;
                }
                worker.start();
                thread = worker;
                return true;
            } catch (OutOfMemoryError e) {
                // Thread.start() can hit the native thread limit.
                return false;
            } catch (ThreadDeath | VirtualMachineError fatal) {
                throw fatal;
            } catch (Throwable e) {
                // On Java 8, thread construction can run arbitrary application childValue() callbacks.
                return false;
            } finally {
                starting.set(false);
            }
        }

        void retry() {
            if (attempted && !running() && !start()) {
                drainQueue();
            }
        }

        private void drainForever() {
            while (true) {
                Registration registration;
                try {
                    registration = (Registration) queue.remove();
                } catch (InterruptedException e) {
                    // Not a reason to stop: the state this thread guards would leak for
                    // good, and the interrupt is not needed for anything. The status is
                    // cleared rather than kept, so the next remove() blocks again instead
                    // of spinning. The JDK's finalizer and cleaner threads survive
                    // interrupts the same way.
                    continue;
                }
                process(registration);
            }
        }

        private void drainQueue() {
            Registration registration;
            while ((registration = (Registration) queue.poll()) != null) {
                process(registration);
            }
        }

        private static void process(Registration registration) {
            Registration.PENDING.remove(registration);
            long handle = registration.handle;
            LongConsumer free = registration.free;
            registration.handle = 0;
            registration.free = null;
            if (handle == 0 || free == null) {
                return;
            }
            try {
                Object lock = registration.lock;
                if (lock != null) {
                    synchronized (lock) {
                        free.accept(handle);
                    }
                } else {
                    free.accept(handle);
                }
            } catch (Throwable e) {
                // A failing cleanup must not stop the worker: the rest of the queue
                // still has to be processed, and there is no one to report to.
            }
        }
    }
}
