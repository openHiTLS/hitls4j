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
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;

import javax.net.ssl.SSLSocketFactory;

final class HiTlsSocketFactory extends SSLSocketFactory {
    private final HiTlsContextData context;

    HiTlsSocketFactory(HiTlsContextData context) {
        this.context = context;
    }

    private SSLParametersImpl clientParameters() {
        SSLParametersImpl params = context.newParameters();
        params.clientMode = true;
        return params;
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
    public Socket createSocket() throws IOException {
        return new HiTlsSocket(context, clientParameters());
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return new HiTlsSocket(context, clientParameters(), host, port, null, 0);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
        return new HiTlsSocket(context, clientParameters(), host, port, localHost, localPort);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return new HiTlsSocket(context, clientParameters(), host, port, null, 0);
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
            throws IOException {
        return new HiTlsSocket(context, clientParameters(), address, port, localAddress, localPort);
    }

    @Override
    public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws IOException {
        return new HiTlsSocket(context, clientParameters(), socket, host, port, null, autoClose);
    }

    /** Server mode socket over an accepted connection from which {@code consumed} was already read. */
    @Override
    public Socket createSocket(Socket socket, InputStream consumed, boolean autoClose) throws IOException {
        return new HiTlsSocket(context, context.newParameters(), socket, null, -1, consumed, autoClose);
    }
}
