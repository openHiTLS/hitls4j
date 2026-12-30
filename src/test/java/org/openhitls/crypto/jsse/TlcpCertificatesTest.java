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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.security.KeyPair;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;

import javax.net.ssl.X509KeyManager;

import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.ExternalResource;
import org.openhitls.crypto.BaseTest;

/** The rules for the certificates of TLCP and DTLCP. */
public class TlcpCertificatesTest extends BaseTest {
    @ClassRule
    public static final ExternalResource PROVIDER = TlcpPki.providerFirst();

    private static X509Certificate certificate(int keyUsage) {
        return TlcpPki.issue(TlcpPki.intermediate(), "rules", keyUsage).leaf();
    }

    private static void assertRejected(String reason, X509Certificate signing, X509Certificate encryption) {
        CertificateException failure = assertThrows(reason, CertificateException.class,
            () -> TlcpCertificates.checkEncryption(signing, encryption));
        assertTrue(failure.getMessage(), failure.getMessage().contains(reason));
    }

    @Test
    public void rolesFollowTheKeyUsage() {
        int[][] usages = {
            {TlcpPki.DIGITAL_SIGNATURE, 1, 0}, {TlcpPki.NON_REPUDIATION, 1, 0},
            {TlcpPki.KEY_ENCIPHERMENT, 0, 1}, {TlcpPki.DATA_ENCIPHERMENT, 0, 1}, {TlcpPki.KEY_AGREEMENT, 0, 1},
            {TlcpPki.SIGN | TlcpPki.ENCRYPT, 1, 1}, {TlcpPki.NO_KEY_USAGE, 0, 0}, {0x06, 0, 0}};
        for (int[] usage : usages) {
            X509Certificate certificate = certificate(usage[0]);
            String label = Integer.toHexString(usage[0]);
            assertEquals(label, usage[1] == 1, TlcpCertificates.canSign(certificate));
            assertEquals(label, usage[2] == 1, TlcpCertificates.canEncrypt(certificate));
        }
        assertEquals("ECDH_ECDSA", TlcpCertificates.encryptionAuthType(certificate(TlcpPki.ENCRYPT)));
        assertEquals("RSA", TlcpCertificates.encryptionAuthType(certificate(TlcpPki.KEY_ENCIPHERMENT)));
    }

    @Test
    public void keysAreSm2AndDifferent() throws Exception {
        TlcpCertificates.checkEncryption(TlcpPki.server().signing.leaf(), TlcpPki.server().encryption.leaf());
        for (String other : new String[] {TestPki.EC, TestPki.RSA}) {
            assertRejected("no SM2 key", TlcpPki.server().signing.leaf(), TestPki.server(other).leaf());
        }
        KeyPair shared = TlcpPki.generateKeyPair();
        assertRejected("same key",
            TlcpPki.issue(TlcpPki.intermediate(), "shared", shared, TlcpPki.SIGN, true).leaf(),
            TlcpPki.issue(TlcpPki.intermediate(), "shared", shared, TlcpPki.ENCRYPT, true).leaf());
    }

    @Test
    public void issuerIsFoundByItsKey() {
        X509Certificate[] signing = TlcpPki.server().signing.chain;
        X509Certificate encryption = TlcpPki.server().encryption.leaf();
        X509Certificate intermediate = TlcpPki.intermediate().certificate;
        X509Certificate[] alone = {signing[0]};
        X509Certificate[] none = {};
        // The issuer comes from the peer or from the trust manager.
        assertTrue(TlcpCertificates.sharesIssuer(signing, encryption, none));
        assertTrue(TlcpCertificates.sharesIssuer(signing, encryption, null));
        assertTrue(TlcpCertificates.sharesIssuer(alone, encryption, new X509Certificate[] {intermediate}));
        assertFalse(TlcpCertificates.sharesIssuer(alone, encryption, none));
        assertFalse(TlcpCertificates.sharesIssuer(alone, encryption,
            new X509Certificate[] {TlcpPki.root().certificate}));
        // Another CA, once under a name of its own and once under the name of the right one.
        TestPki.Authority other = TlcpPki.newIntermediate("other", TlcpPki.root());
        TestPki.Authority impostor = TlcpPki.newIntermediate(TlcpPki.intermediate().name, TlcpPki.root());
        for (TestPki.Authority issuer : new TestPki.Authority[] {other, impostor}) {
            X509Certificate foreign = TlcpPki.issue(issuer, "server", TlcpPki.ENCRYPT).leaf();
            X509Certificate[] anchors = {TlcpPki.root().certificate, issuer.certificate, intermediate};
            assertFalse(issuer.name, TlcpCertificates.sharesIssuer(signing, foreign, anchors));
            // unless it is trusted itself
            assertTrue(TlcpCertificates.sharesIssuer(signing, foreign, new X509Certificate[] {foreign}));
        }
    }

    @Test
    public void reportedCertificates() {
        X509Certificate signing = TlcpPki.server().signing.leaf();
        X509Certificate encryption = TlcpPki.server().encryption.leaf();
        X509Certificate ca = TlcpPki.intermediate().certificate;
        X509Certificate root = TlcpPki.root().certificate;
        X509Certificate[] all = {signing, encryption, ca, root};
        X509Certificate[] signingOnly = {signing, ca, root};
        assertArrayEquals(all, TlcpCertificates.reported(all, true));
        assertArrayEquals(signingOnly, TlcpCertificates.reported(all, false));
        // Some peers send the encryption certificate last.
        X509Certificate[] last = {signing, ca, root, encryption};
        assertArrayEquals(all, TlcpCertificates.reported(last, true));
        assertArrayEquals(signingOnly, TlcpCertificates.reported(last, false));
        assertSame(signingOnly, TlcpCertificates.reported(signingOnly, true));
        assertArrayEquals(all, TlcpCertificates.withEncryption(signingOnly, encryption));

        assertArrayEquals(new X509Certificate[][] {signingOnly, {encryption, ca, root}},
            TlcpCertificates.chains(all));
        assertArrayEquals(new X509Certificate[][] {signingOnly}, TlcpCertificates.chains(signingOnly));
        assertArrayEquals(new X509Certificate[][] {null}, TlcpCertificates.chains(null));
        // A CA certificate that could encrypt is still the issuer.
        TestPki.Authority versatile = TlcpPki.newAuthority("versatile", TlcpPki.root(), 0x06 | TlcpPki.KEY_AGREEMENT);
        TestPki.Identity identity = TlcpPki.issue(versatile, "server", TlcpPki.SIGN);
        assertArrayEquals(new X509Certificate[][] {identity.chain}, TlcpCertificates.chains(identity.chain));
    }

    private static String[] select(boolean signingOnly, int chosen, TestPki.Identity... identities) {
        X509KeyManager keyManager = (X509KeyManager) TestPki.keyManagers("SunX509", identities)[0];
        String[] aliases = new String[identities.length];
        for (int i = 0; i < aliases.length; i++) {
            aliases[i] = "key" + i;
        }
        String[] first = null;
        // The order of the list makes no difference where one pair is the best.
        for (int i = 0; i < aliases.length; i++) {
            TlcpCertificates.Pair pair = TlcpCertificates.select(keyManager, "key" + chosen, aliases, signingOnly);
            String[] found = pair == null ? null : new String[] {pair.signingAlias, pair.encryptionAlias};
            if (i > 0) {
                assertArrayEquals(Arrays.toString(aliases), first, found);
            }
            first = found;
            String head = aliases[0];
            System.arraycopy(aliases, 1, aliases, 0, aliases.length - 1);
            aliases[aliases.length - 1] = head;
        }
        return first;
    }

    @Test
    public void bestPairIsSelected() {
        TlcpPki.Pair a = TlcpPki.pair(TlcpPki.intermediate(), "a");
        TlcpPki.Pair b = TlcpPki.pair(TlcpPki.intermediate(), "b");
        TlcpPki.Pair foreign = TlcpPki.pair(TlcpPki.newIntermediate("other", TlcpPki.root()), "c");
        TestPki.Identity expired = TlcpPki.issue(TlcpPki.intermediate(), "a", TlcpPki.ENCRYPT, false);
        TestPki.Identity versatile = TlcpPki.issue(TlcpPki.intermediate(), "a", TlcpPki.SIGN | TlcpPki.ENCRYPT);
        TestPki.Identity p256 = TestPki.server(TestPki.EC);

        // The chosen alias decides between pairs, by either of its certificates.
        TestPki.Identity[] two = {a.signing, a.encryption, b.signing, b.encryption};
        assertArrayEquals(new String[] {"key0", "key1"}, select(false, 0, two));
        assertArrayEquals(new String[] {"key0", "key1"}, select(false, 1, two));
        assertArrayEquals(new String[] {"key2", "key3"}, select(false, 2, two));
        assertArrayEquals(new String[] {"key2", "key3"}, select(false, 3, two));
        // It does not break up a pair, and what is not SM2 does not count.
        assertArrayEquals(new String[] {"key1", "key2"}, select(false, 0, foreign.encryption, a.signing, a.encryption));
        assertArrayEquals(new String[] {"key1", "key2"}, select(false, 0, p256, a.signing, a.encryption));
        // Valid certificates and those with a single role are preferred.
        assertArrayEquals(new String[] {"key1", "key2"}, select(false, 0, expired, a.signing, a.encryption));
        assertArrayEquals(new String[] {"key1", "key2"}, select(false, 1, versatile, a.signing, a.encryption));
        // The best there is: expired, or of another issuer and subject.
        assertArrayEquals(new String[] {"key0", "key1"}, select(false, 0, a.signing, expired));
        assertArrayEquals(new String[] {"key0", "key1"}, select(false, 0, a.signing, foreign.encryption));

        assertNull(select(false, 0, a.signing));
        assertNull(select(false, 0, a.encryption));
        assertNull(select(false, 0, versatile));
        assertNull(select(true, 0, a.encryption));
        assertNull(select(true, 0, p256));
        assertArrayEquals(new String[] {"key0", null}, select(true, 0, a.signing));
        assertArrayEquals(new String[] {"key1", null}, select(true, 1, a.signing, b.signing));
        assertArrayEquals(new String[] {"key1", "key0"}, select(true, 1, a.encryption, a.signing));
    }
}
