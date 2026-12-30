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

import java.nio.charset.StandardCharsets;
import java.security.AlgorithmConstraints;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLParameters;

/**
 * The configuration of one engine, socket or server socket. Instances are not thread safe;
 * the owner serializes access.
 */
final class SSLParametersImpl implements Cloneable {
    /** Largest datagram a DTLS or DTLCP connection produces unless the application says otherwise. */
    static final int DEFAULT_MAXIMUM_PACKET_SIZE = 1472;
    /** Smallest datagram size openHiTLS accepts. */
    static final int MINIMUM_PACKET_SIZE = 208;

    private static final String[] NO_PROTOCOLS = new String[0];

    final HiTlsFamily family;
    String[] enabledProtocols;
    String[] enabledCipherSuites;
    boolean clientMode;
    boolean needClientAuth;
    boolean wantClientAuth;
    boolean enableSessionCreation = true;
    String endpointIdentificationAlgorithm;
    AlgorithmConstraints algorithmConstraints;
    /** Names for the server_name extension; {@code null} derives one from the peer host. */
    List<SNIServerName> serverNames;
    Collection<SNIMatcher> sniMatchers = Collections.emptyList();
    boolean useCipherSuitesOrder = true;
    String[] applicationProtocols = NO_PROTOCOLS;
    int maximumPacketSize;
    boolean enableRetransmissions = true;
    /** Key exchange groups by their standard names, the most preferred first. */
    String[] namedGroups;

    SSLParametersImpl(HiTlsFamily family, String[] enabledProtocols, String[] enabledCipherSuites) {
        this.family = family;
        this.enabledProtocols = DisabledAlgorithms.withoutDisabled(enabledProtocols);
        this.enabledCipherSuites = DisabledAlgorithms.withoutDisabledSuites(enabledCipherSuites);
        this.maximumPacketSize = defaultPacketSize();
        this.namedGroups = family.tlcp ? HiTlsNamedGroup.permittedForTlcp(HiTlsNamedGroup.tlcpNames(), null)
            : HiTlsNamedGroup.defaultNames(family.datagram);
    }

    private int defaultPacketSize() {
        return family.datagram ? DEFAULT_MAXIMUM_PACKET_SIZE : HiTlsSession.TLS_PACKET_BUFFER_SIZE;
    }

    @Override
    public SSLParametersImpl clone() {
        try {
            SSLParametersImpl copy = (SSLParametersImpl) super.clone();
            copy.enabledProtocols = enabledProtocols.clone();
            copy.enabledCipherSuites = enabledCipherSuites.clone();
            copy.applicationProtocols = applicationProtocols.clone();
            copy.namedGroups = namedGroups.clone();
            return copy;
        } catch (CloneNotSupportedException e) {
            throw new AssertionError(e);
        }
    }

    void setEnabledProtocols(String[] protocols) {
        enabledProtocols = validateProtocols(protocols);
    }

    private String[] validateProtocols(String[] protocols) {
        // What is checked first is the stack's own list, so an unknown name is reported; a name
        // the security property rules out is then dropped, as one the stack does not support
        // would be.
        return DisabledAlgorithms.withoutDisabled(HiTlsProtocol.validate(protocols, family));
    }

    void setEnabledCipherSuites(String[] suites) {
        enabledCipherSuites = HiTlsCipherSuite.validate(suites, family);
    }

    void setNeedClientAuth(boolean need) {
        needClientAuth = need;
        wantClientAuth = false;
    }

    void setWantClientAuth(boolean want) {
        wantClientAuth = want;
        needClientAuth = false;
    }

    /**
     * Builds the public view of this configuration.
     *
     * @param defaultServerNames the names to report when none were set explicitly, may be null
     */
    SSLParameters toSSLParameters(List<SNIServerName> defaultServerNames) {
        SSLParameters params = new SSLParameters(enabledCipherSuites.clone(), enabledProtocols.clone());
        if (needClientAuth) {
            params.setNeedClientAuth(true);
        } else if (wantClientAuth) {
            params.setWantClientAuth(true);
        }
        params.setEndpointIdentificationAlgorithm(endpointIdentificationAlgorithm);
        params.setAlgorithmConstraints(algorithmConstraints);
        // An empty default is not reported: handed back through setSSLParameters it would read as
        // "send no server name" and stick even after the peer host has become known.
        List<SNIServerName> names = serverNames;
        if (names == null && defaultServerNames != null && !defaultServerNames.isEmpty()) {
            names = defaultServerNames;
        }
        if (names != null) {
            params.setServerNames(names);
        }
        params.setSNIMatchers(sniMatchers);
        params.setUseCipherSuitesOrder(useCipherSuitesOrder);
        PlatformApi.setApplicationProtocols(params, applicationProtocols.clone());
        PlatformApi.setMaximumPacketSize(params, maximumPacketSize);
        if (family.datagram) {
            PlatformApi.setEnableRetransmissions(params, enableRetransmissions);
        }
        PlatformApi.setNamedGroups(params, namedGroups.clone());
        return params;
    }

    /** Takes over the settings of {@code params} with the semantics of {@code setSSLParameters}. */
    void apply(SSLParameters params) {
        String[] suites = params.getCipherSuites();
        if (suites != null) {
            suites = HiTlsCipherSuite.validate(suites, family);
        }
        String[] protocols = params.getProtocols();
        if (protocols != null) {
            protocols = validateProtocols(protocols);
        }
        boolean need = params.getNeedClientAuth();
        boolean want = !need && params.getWantClientAuth();
        String identification = params.getEndpointIdentificationAlgorithm();
        AlgorithmConstraints constraints = params.getAlgorithmConstraints();
        List<SNIServerName> names = params.getServerNames();
        if (names != null) {
            names = Collections.unmodifiableList(new ArrayList<>(names));
        }
        Collection<SNIMatcher> matchers = params.getSNIMatchers();
        if (matchers != null) {
            matchers = Collections.unmodifiableList(new ArrayList<>(matchers));
        }
        boolean order = params.getUseCipherSuitesOrder();
        String[] alpn = PlatformApi.getApplicationProtocols(params);
        if (alpn != null) {
            alpn = validateApplicationProtocols(alpn);
        }
        int packetSize = PlatformApi.getMaximumPacketSize(params);
        packetSize = packetSize == 0 ? defaultPacketSize() : packetSize;
        boolean retransmissions = enableRetransmissions;
        if (family.datagram) {
            retransmissions = PlatformApi.getEnableRetransmissions(params);
            packetSize = Math.max(packetSize, MINIMUM_PACKET_SIZE);
        }
        String[] groups = PlatformApi.getNamedGroups(params);

        // Group selection is the last operation that can fail. Only then commit the other settings.
        if (groups != null) {
            setNamedGroups(groups);
        }
        if (suites != null) {
            enabledCipherSuites = suites;
        }
        if (protocols != null) {
            enabledProtocols = protocols;
        }
        needClientAuth = need;
        wantClientAuth = want;
        endpointIdentificationAlgorithm = identification;
        algorithmConstraints = constraints;
        if (names != null) {
            serverNames = names;
        }
        if (matchers != null) {
            sniMatchers = matchers;
        }
        useCipherSuitesOrder = order;
        if (alpn != null) {
            applicationProtocols = alpn;
        }
        maximumPacketSize = packetSize;
        enableRetransmissions = retransmissions;
    }

    /** Enables the groups of {@code groups} that are supported, in the given order. */
    void setNamedGroups(String[] groups) {
        namedGroups = family.tlcp ? HiTlsNamedGroup.permittedForTlcp(groups, null)
            : HiTlsNamedGroup.select(groups, family.datagram);
    }

    private static String[] validateApplicationProtocols(String[] protocols) {
        String[] copy = protocols.clone();
        for (String protocol : copy) {
            if (protocol == null || protocol.isEmpty()) {
                throw new IllegalArgumentException("An application protocol name is null or empty");
            }
            if (protocol.getBytes(StandardCharsets.ISO_8859_1).length > 255) {
                throw new IllegalArgumentException("Application protocol name is too long: " + protocol);
            }
        }
        return copy;
    }

    /** Encodes the ALPN protocols as a ProtocolNameList body, or returns null if there are none. */
    byte[] encodedApplicationProtocols() {
        if (applicationProtocols.length == 0) {
            return null;
        }
        int size = 0;
        byte[][] names = new byte[applicationProtocols.length][];
        for (int i = 0; i < names.length; i++) {
            names[i] = applicationProtocols[i].getBytes(StandardCharsets.ISO_8859_1);
            size += 1 + names[i].length;
        }
        byte[] encoded = new byte[size];
        int offset = 0;
        for (byte[] name : names) {
            encoded[offset++] = (byte) name.length;
            System.arraycopy(name, 0, encoded, offset, name.length);
            offset += name.length;
        }
        return encoded;
    }
}
