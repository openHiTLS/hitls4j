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

import java.lang.reflect.Method;

import javax.net.ssl.SSLParameters;

/**
 * Access to {@link SSLParameters} properties that were added after Java 8 (ALPN protocols, the
 * DTLS settings and, with Java 20, the named groups). The project is compiled for Java 8, so
 * they are reached reflectively and silently unavailable on runtimes that lack them.
 */
final class PlatformApi {
    private static final Method GET_APPLICATION_PROTOCOLS = find("getApplicationProtocols");
    private static final Method SET_APPLICATION_PROTOCOLS = find("setApplicationProtocols", String[].class);
    private static final Method GET_MAXIMUM_PACKET_SIZE = find("getMaximumPacketSize");
    private static final Method SET_MAXIMUM_PACKET_SIZE = find("setMaximumPacketSize", int.class);
    private static final Method GET_RETRANSMISSIONS = find("getEnableRetransmissions");
    private static final Method SET_RETRANSMISSIONS = find("setEnableRetransmissions", boolean.class);
    private static final Method GET_NAMED_GROUPS = find("getNamedGroups");
    private static final Method SET_NAMED_GROUPS = find("setNamedGroups", String[].class);

    private PlatformApi() {
    }

    private static Method find(String name, Class<?>... parameterTypes) {
        try {
            return SSLParameters.class.getMethod(name, parameterTypes);
        } catch (NoSuchMethodException | SecurityException e) {
            return null;
        }
    }

    /** Returns the ALPN protocols of {@code params}, or {@code null} if the runtime has no ALPN API. */
    static String[] getApplicationProtocols(SSLParameters params) {
        Object value = invoke(GET_APPLICATION_PROTOCOLS, params);
        return value instanceof String[] ? (String[]) value : null;
    }

    static void setApplicationProtocols(SSLParameters params, String[] protocols) {
        invoke(SET_APPLICATION_PROTOCOLS, params, (Object) protocols);
    }

    /** Returns the DTLS packet size of {@code params}, or 0 if the runtime has no DTLS API. */
    static int getMaximumPacketSize(SSLParameters params) {
        Object value = invoke(GET_MAXIMUM_PACKET_SIZE, params);
        return value instanceof Integer ? (Integer) value : 0;
    }

    static void setMaximumPacketSize(SSLParameters params, int size) {
        invoke(SET_MAXIMUM_PACKET_SIZE, params, size);
    }

    static boolean getEnableRetransmissions(SSLParameters params) {
        return !Boolean.FALSE.equals(invoke(GET_RETRANSMISSIONS, params));
    }

    static void setEnableRetransmissions(SSLParameters params, boolean enabled) {
        invoke(SET_RETRANSMISSIONS, params, enabled);
    }

    /**
     * Returns the named groups of {@code params}, or {@code null} if none were set or the runtime
     * has no named group API.
     */
    static String[] getNamedGroups(SSLParameters params) {
        Object value = invoke(GET_NAMED_GROUPS, params);
        return value instanceof String[] ? (String[]) value : null;
    }

    static void setNamedGroups(SSLParameters params, String[] groups) {
        invoke(SET_NAMED_GROUPS, params, (Object) groups);
    }

    private static Object invoke(Method method, Object target, Object... args) {
        if (method == null) {
            return null;
        }
        try {
            return method.invoke(target, args);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return null;
        }
    }
}
