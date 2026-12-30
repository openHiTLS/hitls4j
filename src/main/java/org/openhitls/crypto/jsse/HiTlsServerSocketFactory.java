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

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;

import javax.net.ssl.SSLServerSocketFactory;

final class HiTlsServerSocketFactory extends SSLServerSocketFactory {
    private static final int DEFAULT_BACKLOG = 50;

    private final HiTlsContextData context;

    HiTlsServerSocketFactory(HiTlsContextData context) {
        this.context = context;
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return DisabledAlgorithms.withoutDisabledSuites(HiTlsCipherSuite.defaultNames(context.family));
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return DisabledAlgorithms.withoutDisabledSuites(HiTlsCipherSuite.supportedNames(context.family));
    }

    @Override
    public ServerSocket createServerSocket() throws IOException {
        return new HiTlsServerSocket(context);
    }

    @Override
    public ServerSocket createServerSocket(int port) throws IOException {
        return new HiTlsServerSocket(context, port, DEFAULT_BACKLOG, null);
    }

    @Override
    public ServerSocket createServerSocket(int port, int backlog) throws IOException {
        return new HiTlsServerSocket(context, port, backlog, null);
    }

    @Override
    public ServerSocket createServerSocket(int port, int backlog, InetAddress address) throws IOException {
        return new HiTlsServerSocket(context, port, backlog, address);
    }
}
