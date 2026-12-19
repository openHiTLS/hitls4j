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

import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;

/** What an initialized {@code SSLContext} shares with its engines and sockets. */
final class HiTlsContextData {
    final boolean dtls;
    final X509KeyManager keyManager;
    final X509TrustManager trustManager;
    final HiTlsSessionContext clientSessionContext;
    final HiTlsSessionContext serverSessionContext;
    private final String[] defaultProtocols;

    HiTlsContextData(boolean dtls, String[] defaultProtocols, X509KeyManager keyManager,
            X509TrustManager trustManager) {
        this.dtls = dtls;
        this.defaultProtocols = defaultProtocols.clone();
        this.keyManager = keyManager;
        this.trustManager = trustManager;
        this.clientSessionContext = new HiTlsSessionContext(dtls, false);
        this.serverSessionContext = new HiTlsSessionContext(dtls, true);
    }

    /** Returns a fresh parameter set with the defaults of this context. */
    SSLParametersImpl newParameters() {
        return new SSLParametersImpl(dtls, defaultProtocols, HiTlsCipherSuite.defaultNames());
    }

    /** Returns a parameter set with everything the context supports enabled. */
    SSLParametersImpl supportedParameters() {
        SSLParametersImpl params = new SSLParametersImpl(dtls, HiTlsProtocol.supported(dtls),
            HiTlsCipherSuite.supportedNames());
        // getSupportedSSLParameters reports what the provider can do: a disabled protocol or
        // named group stays listed, but a disabled cipher suite does not, as in SunJSSE.
        params.enabledProtocols = HiTlsProtocol.supported(dtls);
        params.enabledCipherSuites = DisabledAlgorithms.withoutDisabledSuites(HiTlsCipherSuite.supportedNames());
        params.namedGroups = HiTlsNamedGroup.supportedNames(dtls);
        return params;
    }
}
