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

import java.net.IDN;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

/**
 * Endpoint identification for trust managers that cannot do it themselves, i.e. plain
 * {@code X509TrustManager} implementations. An {@code X509ExtendedTrustManager} receives the
 * engine or socket and performs the check on its own.
 */
final class HostnameChecker {
    private static final int SAN_DNS_NAME = 2;
    private static final int SAN_IP_ADDRESS = 7;

    private HostnameChecker() {
    }

    /** Returns whether {@code host} is an IPv4 or IPv6 address literal. No name lookup is done. */
    static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        if (host.indexOf(':') >= 0) {
            return true;
        }
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                if (part.charAt(i) < '0' || part.charAt(i) > '9') {
                    return false;
                }
            }
            if (Integer.parseInt(part) > 255) {
                return false;
            }
        }
        return true;
    }

    /**
     * Checks that the certificate was issued for the host.
     *
     * @param algorithm the endpoint identification algorithm, "HTTPS" or "LDAPS"
     * @throws CertificateException if the algorithm is unknown or the certificate does not match
     */
    static void check(String host, X509Certificate cert, String algorithm) throws CertificateException {
        if (!"HTTPS".equalsIgnoreCase(algorithm) && !"LDAPS".equalsIgnoreCase(algorithm)) {
            throw new CertificateException("Unknown identification algorithm: " + algorithm);
        }
        if (host == null || host.isEmpty()) {
            throw new CertificateException("No peer host name to check the certificate against");
        }
        String name = host;
        if (name.startsWith("[") && name.endsWith("]")) {
            name = name.substring(1, name.length() - 1);
        }
        if (isIpLiteral(name)) {
            checkAddress(name, cert);
        } else {
            checkDnsName(name, cert);
        }
    }

    private static void checkAddress(String host, X509Certificate cert) throws CertificateException {
        byte[] expected = parseAddress(host);
        Collection<List<?>> names = cert.getSubjectAlternativeNames();
        if (expected != null && names != null) {
            for (List<?> name : names) {
                if (name.size() >= 2 && Integer.valueOf(SAN_IP_ADDRESS).equals(name.get(0))
                        && name.get(1) instanceof String
                        && Arrays.equals(expected, parseAddress((String) name.get(1)))) {
                    return;
                }
            }
        }
        throw new CertificateException("No subject alternative name matching IP address " + host + " found");
    }

    /** Parses an address literal. The argument is known to be a literal, so nothing is resolved. */
    private static byte[] parseAddress(String literal) {
        try {
            int zone = literal.indexOf('%');
            return InetAddress.getByName(zone < 0 ? literal : literal.substring(0, zone)).getAddress();
        } catch (UnknownHostException | SecurityException e) {
            return null;
        }
    }

    private static void checkDnsName(String host, X509Certificate cert) throws CertificateException {
        String expected = normalize(host);
        if (expected == null) {
            throw new CertificateException("Illegal host name: " + host);
        }
        boolean hasDnsName = false;
        Collection<List<?>> names = cert.getSubjectAlternativeNames();
        if (names != null) {
            for (List<?> name : names) {
                if (name.size() >= 2 && Integer.valueOf(SAN_DNS_NAME).equals(name.get(0))
                        && name.get(1) instanceof String) {
                    hasDnsName = true;
                    if (matches(expected, (String) name.get(1))) {
                        return;
                    }
                }
            }
        }
        if (hasDnsName) {
            throw new CertificateException("No subject alternative DNS name matching " + host + " found");
        }
        // Certificates without any DNS name are identified by their most specific common name.
        String commonName = commonName(cert);
        if (commonName != null && matches(expected, commonName)) {
            return;
        }
        throw new CertificateException("No name matching " + host + " found");
    }

    private static String commonName(X509Certificate cert) {
        try {
            List<Rdn> rdns = new LdapName(cert.getSubjectX500Principal().getName()).getRdns();
            // LdapName lists the most specific RDN last.
            for (int i = rdns.size() - 1; i >= 0; i--) {
                Rdn rdn = rdns.get(i);
                if ("CN".equalsIgnoreCase(rdn.getType()) && rdn.getValue() instanceof String) {
                    return (String) rdn.getValue();
                }
            }
        } catch (InvalidNameException e) {
            // no usable common name
        }
        return null;
    }

    private static String normalize(String name) {
        String value = name;
        if (value.endsWith(".")) {
            value = value.substring(0, value.length() - 1);
        }
        try {
            value = IDN.toASCII(value);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return value.isEmpty() ? null : value.toLowerCase(Locale.ROOT);
    }

    /**
     * Matches a host name against a certificate name. A wildcard is honoured only as the whole
     * left-most label and never for a name with fewer than three labels.
     */
    private static boolean matches(String host, String certName) {
        String pattern = certName.toLowerCase(Locale.ROOT);
        if (pattern.endsWith(".")) {
            pattern = pattern.substring(0, pattern.length() - 1);
        }
        if (pattern.isEmpty()) {
            return false;
        }
        if (pattern.indexOf('*') < 0) {
            return host.equals(pattern);
        }
        if (!pattern.startsWith("*.") || pattern.indexOf('*', 1) >= 0) {
            return false;
        }
        String suffix = pattern.substring(1);
        if (suffix.indexOf('.', 1) < 0 || !host.endsWith(suffix)) {
            return false;
        }
        String label = host.substring(0, host.length() - suffix.length());
        return !label.isEmpty() && label.indexOf('.') < 0;
    }
}
