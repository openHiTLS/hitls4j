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
import java.net.Socket;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;

/** Server socket whose accepted sockets inherit its TLS configuration. */
final class HiTlsServerSocket extends SSLServerSocket {
    private final HiTlsContextData context;
    private final SSLParametersImpl params;

    HiTlsServerSocket(HiTlsContextData context) throws IOException {
        super();
        this.context = context;
        this.params = context.newParameters();
    }

    HiTlsServerSocket(HiTlsContextData context, int port, int backlog, InetAddress address) throws IOException {
        super(port, backlog, address);
        this.context = context;
        this.params = context.newParameters();
    }

    @Override
    public Socket accept() throws IOException {
        SSLParametersImpl accepted;
        synchronized (params) {
            accepted = params.clone();
        }
        HiTlsSocket socket = new HiTlsSocket(context, accepted);
        implAccept(socket);
        return socket;
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return DisabledAlgorithms.withoutDisabledSuites(HiTlsCipherSuite.supportedNames(context.family));
    }

    @Override
    public String[] getEnabledCipherSuites() {
        synchronized (params) {
            return params.enabledCipherSuites.clone();
        }
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        synchronized (params) {
            params.setEnabledCipherSuites(suites);
        }
    }

    @Override
    public String[] getSupportedProtocols() {
        return HiTlsProtocol.supported(context.family);
    }

    @Override
    public String[] getEnabledProtocols() {
        synchronized (params) {
            return params.enabledProtocols.clone();
        }
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        synchronized (params) {
            params.setEnabledProtocols(protocols);
        }
    }

    @Override
    public void setNeedClientAuth(boolean need) {
        synchronized (params) {
            params.setNeedClientAuth(need);
        }
    }

    @Override
    public boolean getNeedClientAuth() {
        synchronized (params) {
            return params.needClientAuth;
        }
    }

    @Override
    public void setWantClientAuth(boolean want) {
        synchronized (params) {
            params.setWantClientAuth(want);
        }
    }

    @Override
    public boolean getWantClientAuth() {
        synchronized (params) {
            return params.wantClientAuth;
        }
    }

    @Override
    public void setUseClientMode(boolean mode) {
        synchronized (params) {
            params.clientMode = mode;
        }
    }

    @Override
    public boolean getUseClientMode() {
        synchronized (params) {
            return params.clientMode;
        }
    }

    @Override
    public void setEnableSessionCreation(boolean flag) {
        synchronized (params) {
            params.enableSessionCreation = flag;
        }
    }

    @Override
    public boolean getEnableSessionCreation() {
        synchronized (params) {
            return params.enableSessionCreation;
        }
    }

    @Override
    public SSLParameters getSSLParameters() {
        synchronized (params) {
            return params.toSSLParameters(null);
        }
    }

    @Override
    public void setSSLParameters(SSLParameters sslParameters) {
        if (sslParameters == null) {
            throw new IllegalArgumentException("SSLParameters must not be null");
        }
        synchronized (params) {
            params.apply(sslParameters);
        }
    }

    @Override
    public String toString() {
        return "HiTlsServerSocket[" + super.toString() + "]";
    }
}
