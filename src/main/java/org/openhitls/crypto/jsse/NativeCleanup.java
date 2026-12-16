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
 * Frees native state when the object that owns it has been garbage collected, in place of a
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
 * <p>The worker is a daemon: as with finalizers, native state that is still owned when the
 * JVM exits is released by the process ending, not by a last round of cleanup.</p>
 */
final class NativeCleanup {
    private NativeCleanup() {
    }

    /**
     * Registers that {@code free} releases {@code handle} once {@code owner} has become
     * unreachable. Not registered for a handle of 0, which stands for "nothing to free".
     */
    static Registration register(Object owner, long handle, LongConsumer free) {
        Registration registration = new Registration(owner, handle, free);
        if (handle != 0) {
            Registration.PENDING.add(registration);
        }
        return registration;
    }

    /** One native handle, freed when the object that owned it is gone. */
    static final class Registration extends PhantomReference<Object> {
        /**
         * The registrations that have not been processed. A phantom reference that nothing
         * points to anymore is not enqueued, so this set is what keeps them working until
         * the worker has seen them.
         */
        private static final Set<Registration> PENDING =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
        private static final ReferenceQueue<Object> QUEUE = new ReferenceQueue<>();

        static {
            Thread worker = new Thread(Registration::drain, "hitls4j-native-cleanup");
            worker.setDaemon(true);
            worker.start();
        }

        private volatile long handle;
        private volatile LongConsumer free;

        private Registration(Object owner, long handle, LongConsumer free) {
            super(owner, QUEUE);
            this.handle = handle;
            this.free = free;
        }

        /** Stops the worker from freeing state that the owner has already released itself. */
        void cancel() {
            PENDING.remove(this);
            handle = 0;
            free = null;
        }

        private static void drain() {
            while (true) {
                Registration registration;
                try {
                    registration = (Registration) QUEUE.remove();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                PENDING.remove(registration);
                long handle = registration.handle;
                LongConsumer free = registration.free;
                registration.handle = 0;
                registration.free = null;
                if (handle != 0 && free != null) {
                    try {
                        free.accept(handle);
                    } catch (Throwable e) {
                        // A failing cleanup must not stop the worker: the rest of the queue
                        // still has to be processed, and there is no one to report to.
                    }
                }
            }
        }
    }
}
