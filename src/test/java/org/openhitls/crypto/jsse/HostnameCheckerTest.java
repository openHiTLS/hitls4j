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

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.List;

import org.junit.Test;
import org.openhitls.crypto.BaseTest;

/**
 * The host name checks of {@link HostnameChecker}: address literals are recognised without any
 * name lookup, and a wildcard must not cover a public suffix.
 */
public class HostnameCheckerTest extends BaseTest {

    @Test
    public void recognizesAddressLiteralsWithoutResolving() {
        assertTrue(HostnameChecker.isIpLiteral("127.0.0.1"));
        assertTrue(HostnameChecker.isIpLiteral("8.8.4.4"));
        assertTrue(HostnameChecker.isIpLiteral("255.255.255.255"));
        assertTrue(HostnameChecker.isIpLiteral("::1"));
        assertTrue(HostnameChecker.isIpLiteral("fe80::1"));
        assertTrue(HostnameChecker.isIpLiteral("::ffff:192.168.0.1"));
        assertTrue(HostnameChecker.isIpLiteral("2001:db8:0:1:2:3:4:5"));
        assertTrue(HostnameChecker.isIpLiteral("1:2:3:4:5:6:7:8"));
        // IPv6 with an RFC 6874 zone id.
        assertTrue(HostnameChecker.isIpLiteral("fe80::1%eth0"));
        assertTrue(HostnameChecker.isIpLiteral("::ffff:192.168.0.1%1"));
        // An IPv4 tail stands for the last two groups, and only at the end of the address.
        assertTrue(HostnameChecker.isIpLiteral("64:ff9b::192.0.2.33"));
        assertTrue(HostnameChecker.isIpLiteral("2001:db8::1:192.0.2.33"));
        assertFalse("an IPv4 tail before ::", HostnameChecker.isIpLiteral("1.2.3.4::"));
        assertFalse("an IPv4 tail in the middle", HostnameChecker.isIpLiteral("1:2.3.4.5::6"));
        assertFalse("an IPv4 tail inside a group", HostnameChecker.isIpLiteral("1:2:3:4:5:6:1.2.3.4:8"));
        // A zone id belongs to an IPv6 address only, and is not optional.
        assertFalse(HostnameChecker.isIpLiteral("1.2.3.4%eth0"));
        assertFalse(HostnameChecker.isIpLiteral("fe80::1%"));
        assertFalse(HostnameChecker.isIpLiteral("%eth0"));
        // Hex digits are ASCII: full-width digits are not hex in an address.
        assertFalse(HostnameChecker.isIpLiteral("ｆe80::1"));
        assertFalse(HostnameChecker.isIpLiteral("fe80::１"));

        assertFalse(HostnameChecker.isIpLiteral("localhost"));
        assertFalse(HostnameChecker.isIpLiteral("example.com"));
        // Not a dotted quad, not a legal IPv6 address: a host name that merely contains a colon
        // must not be mistaken for an address (and therefore never resolved).
        assertFalse(HostnameChecker.isIpLiteral("example.com:443"));
        assertFalse(HostnameChecker.isIpLiteral("host:port"));
        assertFalse(HostnameChecker.isIpLiteral("256.1.1.1"));
        assertFalse(HostnameChecker.isIpLiteral("1.2.3"));
        assertFalse(HostnameChecker.isIpLiteral("1.2.3.4.5"));
        assertFalse(HostnameChecker.isIpLiteral("1.2.3.4x"));
        assertFalse(HostnameChecker.isIpLiteral("1:2:3:4:5:6:7:8:9"));
        assertFalse(HostnameChecker.isIpLiteral("::1::2"));
        assertFalse(HostnameChecker.isIpLiteral("gggg::1"));
        assertFalse(HostnameChecker.isIpLiteral("12345::1"));
    }

    @Test
    public void wildcardDoesNotCoverAPublicSuffix() throws Exception {
        TestPki.Identity coUk = TestPki.issue(TestPki.intermediate(TestPki.EC), "co.uk leaf",
            TestPki.EC, new String[] {"*.co.uk"}, null, true);
        expectMismatch("foo.co.uk", coUk.leaf());
        expectMismatch("www.foo.co.uk", coUk.leaf());

        TestPki.Identity example = TestPki.issue(TestPki.intermediate(TestPki.EC), "example leaf",
            TestPki.EC, new String[] {"*.example.com"}, null, true);
        HostnameChecker.check("foo.example.com", example.leaf(), "HTTPS");
        // The wildcard covers only the whole left-most label.
        expectMismatch("bar.foo.example.com", example.leaf());

        // A wildcard below a multi-label public suffix covers the single label its holder owns:
        // "co.uk" is public but "company.co.uk" is not, so this must still match. This vector
        // fails if the exact suffix lookup is ever widened into a suffix or containment match.
        TestPki.Identity company = TestPki.issue(TestPki.intermediate(TestPki.EC), "company leaf",
            TestPki.EC, new String[] {"*.company.co.uk"}, null, true);
        HostnameChecker.check("www.company.co.uk", company.leaf(), "HTTPS");
        expectMismatch("deep.www.company.co.uk", company.leaf());

        TestPki.Identity singleLabel = TestPki.issue(TestPki.intermediate(TestPki.EC), "single label leaf",
            TestPki.EC, new String[] {"*.com"}, null, true);
        expectMismatch("foo.com", singleLabel.leaf());
    }

    @Test
    public void addressLiteralsAreMatchedWithoutAnyLookup() throws Exception {
        // The well-known server certificate carries 127.0.0.1 and ::1.
        X509Certificate cert = TestPki.server(TestPki.EC).leaf();

        // An IPv4 tail and the IPv4-mapped form, then rejection vectors not covered above.
        assertTrue(HostnameChecker.isIpLiteral("fe80::a:bcd:1.2.3.4"));
        assertTrue(HostnameChecker.isIpLiteral("::ffff:127.0.0.1"));
        assertFalse("colons alone do not make an address", HostnameChecker.isIpLiteral("a:b"));
        assertFalse(HostnameChecker.isIpLiteral(":::1"));
        assertFalse(HostnameChecker.isIpLiteral(":1"));
        assertFalse(HostnameChecker.isIpLiteral("1:"));
        assertFalse(HostnameChecker.isIpLiteral("fe80::g"));
        assertFalse(HostnameChecker.isIpLiteral("1::2.3.4.256"));
        assertFalse(HostnameChecker.isIpLiteral("1.2.3.256"));

        // A well-formed literal matches the certificate, without a lookup.
        HostnameChecker.check("::1", cert, "HTTPS");
        // The IPv4-mapped form of an address is that address: the certificate names 127.0.0.1.
        HostnameChecker.check("[::ffff:127.0.0.1]", cert, "HTTPS");
        try {
            HostnameChecker.check("fe80::1", cert, "HTTPS");
            fail("the certificate has no such address");
        } catch (CertificateException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("IP address"));
        }
        // "a:b" is neither an address literal nor a legal name: it fails without a lookup, where
        // it used to be handed to the resolver.
        try {
            HostnameChecker.check("a:b", cert, "HTTPS");
            fail("a:b is neither an address literal nor a legal name");
        } catch (CertificateException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("a:b"));
            assertFalse("not treated as an address", expected.getMessage().contains("IP address"));
        }
    }

    @Test
    public void subnetSanIsRejectedWithoutALookup() throws Exception {
        X509Certificate cert = TestPki.serverWithSubnetSan();
        // The parser accepts the eight octets and offers the entry — that is what makes such a
        // certificate hostile input: its string form is not an address literal, and the check must
        // reject it rather than hand the string to a resolver.
        boolean hasIpSan = false;
        for (List<?> name : cert.getSubjectAlternativeNames()) {
            hasIpSan |= name.size() >= 2 && Integer.valueOf(7).equals(name.get(0));
        }
        assertTrue("the certificate offers its iPAddress entry", hasIpSan);
        for (String host : new String[] {"192.0.2.0", "192.0.2.7", "127.0.0.1"}) {
            try {
                HostnameChecker.check(host, cert, "HTTPS");
                fail(host + " must not match a subnet subject alternative name");
            } catch (CertificateException expected) {
                // expected
            }
        }
    }

    private static void expectMismatch(String host, X509Certificate certificate) {
        try {
            HostnameChecker.check(host, certificate, "HTTPS");
            fail("Expected a mismatch for host " + host);
        } catch (CertificateException expected) {
            assertFalse(expected.getMessage().isEmpty());
        }
    }
}