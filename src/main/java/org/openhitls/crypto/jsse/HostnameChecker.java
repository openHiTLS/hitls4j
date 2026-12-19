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
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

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

    /**
     * Multi-label public suffixes that a wildcard must not cover: a name like {@code *.co.uk} is
     * not a whole label owned by its holder and must not match. A best-effort subset of the
     * Public Suffix List; the single-label suffixes (as in {@code *.com}) are already excluded by
     * {@link #matches} directly.
     */
    private static final Set<String> PUBLIC_SUFFIXES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
        // country-code second-level suffixes
        "co.uk", "org.uk", "me.uk", "net.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "sch.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "ad.jp", "go.jp", "gr.jp", "ed.jp", "lg.jp",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "firm.in", "gen.in",
        "co.za", "net.za", "org.za", "gov.za", "ac.za", "edu.za",
        "co.kr", "ne.kr", "or.kr", "re.kr", "go.kr", "ac.kr", "pe.kr",
        "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
        "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
        "com.co", "net.co", "org.co", "gov.co", "edu.co",
        "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg", "per.sg",
        "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk", "idv.hk",
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
        "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw", "idv.tw",
        "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
        "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
        "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
        "com.ru", "net.ru", "org.ru", "edu.ru",
        "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il")));

    private HostnameChecker() {
    }

    /** Returns whether {@code host} is an IPv4 or IPv6 address literal. No name lookup is done. */
    static boolean isIpLiteral(String host) {
        return host != null && !host.isEmpty() && parseAddress(host) != null;
    }

    /**
     * Parses an address literal into its bytes. The argument may be any string; a string that is
     * not a well-formed literal has no bytes instead of being looked up as a name, which is the
     * whole point: a certificate can carry an iPAddress entry whose string form is not an address
     * literal, and it must be rejected rather than handed to a resolver. An optional RFC 6874 zone
     * id (as in {@code fe80::1%eth0}) is dropped, as it is not part of the bytes.
     */
    private static byte[] parseAddress(String literal) {
        String address = literal;
        int zone = address.indexOf('%');
        if (zone >= 0) {
            // A zone id (RFC 6874) belongs to an IPv6 address, and it is not optional: a zone
            // on anything else, or an empty one, is not an address literal.
            if (zone == 0 || zone == address.length() - 1 || address.indexOf(':') < 0) {
                return null;
            }
            address = address.substring(0, zone);
        }
        return address.indexOf(':') >= 0 ? parseIpv6(address) : parseIpv4(address);
    }

    private static byte[] parseIpv4(String literal) {
        String[] parts = literal.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] address = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            for (int j = 0; j < part.length(); j++) {
                if (part.charAt(j) < '0' || part.charAt(j) > '9') {
                    return null;
                }
            }
            if (Integer.parseInt(part) > 255) {
                return null;
            }
            address[i] = (byte) Integer.parseInt(part);
        }
        return address;
    }

    /**
     * Parses an IPv6 literal, RFC 4291 syntax, into its 16 bytes; returns null if the string is
     * not one. One run of groups may be compressed with "::", and the last group may be an IPv4
     * dotted quad, which counts as two groups.
     */
    private static byte[] parseIpv6(String literal) {
        int compression = literal.indexOf("::");
        if (compression >= 0 && literal.indexOf("::", compression + 1) >= 0) {
            return null; // the address may be compressed in one place only
        }
        if (compression < 0) {
            int[] groups = parseIpv6Groups(literal, 0, literal.length(), true);
            if (groups == null || groups.length != 8) {
                return null;
            }
            byte[] address = new byte[16];
            fillIpv6Groups(address, 0, groups);
            return ipv4OrMapped(address);
        }
        // An IPv4 tail stands for the last two groups and only at the very end of the
        // address (RFC 4291): what comes before a "::" is all IPv6 groups.
        int[] head = parseIpv6Groups(literal, 0, compression, false);
        int[] tail = parseIpv6Groups(literal, compression + 2, literal.length(), true);
        if (head == null || tail == null || head.length + tail.length > 7) {
            // The compression stands for at least one zero group.
            return null;
        }
        byte[] address = new byte[16];
        fillIpv6Groups(address, 0, head);
        fillIpv6Groups(address, 8 - tail.length, tail);
        return ipv4OrMapped(address);
    }

    /**
     * Returns the address, with an IPv4-mapped IPv6 address reduced to the four IPv4 bytes it
     * carries: it is that address, and a certificate names it in its IPv4 form. Both sides of a
     * comparison go through this method, so the reduction is symmetric.
     */
    private static byte[] ipv4OrMapped(byte[] address) {
        for (int i = 0; i < 10; i++) {
            if (address[i] != 0) {
                return address;
            }
        }
        if ((address[10] & 0xFF) == 0xFF && (address[11] & 0xFF) == 0xFF) {
            return Arrays.copyOfRange(address, 12, 16);
        }
        return address;
    }

    /**
     * Parses the groups between the bounds of the literal; null if they are not well formed.
     * An IPv4 tail is accepted only when {@code ipv4Tail} allows it, which is the case when
     * the bounds reach the end of the whole address.
     */
    private static int[] parseIpv6Groups(String literal, int from, int to, boolean ipv4Tail) {
        if (from == to) {
            return new int[0];
        }
        int count = 1;
        for (int i = from; i < to; i++) {
            if (literal.charAt(i) == ':') {
                count++;
            }
        }
        int[] groups = new int[count];
        for (int i = 0; i < count; i++) {
            int colon = i < count - 1 ? literal.indexOf(':', from) : to;
            String group = literal.substring(from, colon);
            if (group.isEmpty()) {
                return null; // a ':' more at the start or end of this part
            }
            if (group.indexOf('.') >= 0) {
                // An IPv4 tail stands in for the last two groups, and it must be the last one.
                if (i != count - 1 || !ipv4Tail) {
                    return null;
                }
                byte[] v4 = parseIpv4(group);
                if (v4 == null) {
                    return null;
                }
                int[] withTail = new int[count + 1];
                System.arraycopy(groups, 0, withTail, 0, count - 1);
                withTail[count - 1] = ((v4[0] & 0xff) << 8) | (v4[1] & 0xff);
                withTail[count] = ((v4[2] & 0xff) << 8) | (v4[3] & 0xff);
                return withTail;
            }
            if (group.length() > 4) {
                return null;
            }
            for (int j = 0; j < group.length(); j++) {
                char c = group.charAt(j);
                if ((c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F')) {
                    // Hex digits are ASCII: full-width digits are not hex here.
                    return null;
                }
            }
            groups[i] = Integer.parseInt(group, 16);
            from = colon + 1;
        }
        return groups;
    }

    private static void fillIpv6Groups(byte[] address, int offset, int[] groups) {
        for (int i = 0; i < groups.length; i++) {
            address[2 * (offset + i)] = (byte) (groups[i] >> 8);
            address[2 * (offset + i) + 1] = (byte) groups[i];
        }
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
        // A wildcard must not cover a public suffix: "*.co.uk" matches nothing.
        if (PUBLIC_SUFFIXES.contains(suffix.substring(1))) {
            return false;
        }
        String label = host.substring(0, host.length() - suffix.length());
        return !label.isEmpty() && label.indexOf('.') < 0;
    }
}
