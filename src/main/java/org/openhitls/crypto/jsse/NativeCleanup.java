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
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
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
 * <p>The worker is a daemon thread that outlives interrupts: the native state it guards leaks
 * for good if it stops, and nothing it does depends on being responsive to one. A container
 * that interrupts or fails to start it does not end reclamation: every
 * {@link #register registration} drains the queue once as well, so the work continues on the
 * threads that keep creating connections. As with finalizers, native state that is still
 * owned when the JVM exits is released by the process ending, not by a last round of
 * cleanup.</p>
 */
final class NativeCleanup {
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
        Registration registration = new Registration(owner, handle, free, lock);
        if (handle != 0) {
            Registration.PENDING.add(registration);
        }
        Registration.drainQueue();
        return registration;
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
        private static final ReferenceQueue<Object> QUEUE = new ReferenceQueue<>();

        static {
            startWorker();
        }

        /** The monitor of the owner, under which the handle is freed; may be null. */
        private final Object lock;
        private volatile long handle;
        private volatile LongConsumer free;

        private Registration(Object owner, long handle, LongConsumer free, Object lock) {
            super(owner, QUEUE);
            this.handle = handle;
            this.free = free;
            this.lock = lock;
        }

        /** Stops the worker from freeing state that the owner has already released itself. */
        void cancel() {
            PENDING.remove(this);
            handle = 0;
            free = null;
        }

        /**
         * Starts the worker that frees what the application has lost. A thread of the
         * root group with no context class loader: whichever application happens to create
         * the first connection must not be pinned by a thread that never exits. If it
         * cannot start — the thread limit, an out of memory — the class stays usable, and
         * the registrations themselves do the work, in {@link #register}.
         */
        private static void startWorker() {
            try {
                Thread worker = new Thread(rootGroup(), Registration::drainForever,
                    "hitls4j-native-cleanup");
                worker.setDaemon(true);
                worker.setContextClassLoader(null);
                worker.start();
            } catch (Throwable e) {
                // Without the worker, register() picks up the work; there is no one to
                // report to, and throwing here would make the class unusable for good.
            }
        }

        /** The outermost thread group, so the worker is not tied to any application's. */
        private static ThreadGroup rootGroup() {
            ThreadGroup group = Thread.currentThread().getThreadGroup();
            while (group.getParent() != null) {
                group = group.getParent();
            }
            return group;
        }

        private static void drainForever() {
            while (true) {
                Registration registration;
                try {
                    registration = (Registration) QUEUE.remove();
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

        /**
         * The worker's loop without the blocking wait, for the registering threads: covers
         * a worker that could not start, or one that a container has stopped.
         */
        private static void drainQueue() {
            Registration registration;
            while ((registration = (Registration) QUEUE.poll()) != null) {
                process(registration);
            }
        }

        private static void process(Registration registration) {
            PENDING.remove(registration);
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
