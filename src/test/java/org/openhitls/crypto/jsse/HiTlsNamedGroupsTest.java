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

import java.security.Security;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;
import org.junit.BeforeClass;
import org.junit.Test;
import org.openhitls.crypto.BaseTest;

/**
 * The key exchange groups: the defaults, the system property {@code jdk.tls.namedGroups} and
 * {@code SSLParameters.setNamedGroups}, checked against the hello messages on the wire.
 */
public class HiTlsNamedGroupsTest extends BaseTest {
    private static final String PROPERTY = HiTlsNamedGroup.PROPERTY;
    private static final String TLS13 = "TLSv1.3";
    private static final String TLS12 = "TLSv1.2";
    private static final String DTLS13 = "DTLSv1.3";
    private static final String DTLS12 = "DTLSv1.2";
    private static final String JDK = "SunJSSE";
    private static final String X25519_MLKEM768 = "X25519MLKEM768";
    private static final String[] VERSIONS_13 = {TLS13, DTLS13};
    private static final String[] VERSIONS_12 = {TLS12, DTLS12};

    /**
     * SunJSSE reads the system property once, when its group table is first used. A handshake of
     * its own makes that happen before this class changes the property.
     */
    @BeforeClass
    public static void letJdkProviderReadItsDefaults() {
        if (Security.getProvider(JDK) == null) {
            return;
        }
        try {
            SSLContext client = TestPki.context("TLS", JDK, null, TestPki.trustRoot());
            SSLContext server = TestPki.context("TLS", JDK, TestPki.keyManagers(TestPki.server(TestPki.EC)),
                TestPki.trustRoot());
            EnginePair.tls(client, server).handshake();
        } catch (Exception | AssertionError e) {
            // Tests that need SunJSSE find out themselves.
        }
    }

    private static boolean datagram(String protocol) {
        return protocol.startsWith("DTLS");
    }

    private static boolean supported(String group, boolean datagram) {
        return Arrays.asList(HiTlsNamedGroup.supportedNames(datagram)).contains(group);
    }

    private static void assumeSupported(String group, String protocol) {
        assumeTrue("openHiTLS has no " + group + " for " + protocol, supported(group, datagram(protocol)));
        // A disabled group stays supported but cannot be enabled.
        assumeTrue(group + " is ruled out by jdk.tls.disabledAlgorithms",
            !DisabledAlgorithms.disabled(group));
    }

    private static boolean hasNamedGroupApi() {
        try {
            SSLParameters.class.getMethod("getNamedGroups");
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    private static void restore(String before) {
        if (before == null) {
            System.clearProperty(PROPERTY);
        } else {
            System.setProperty(PROPERTY, before);
        }
    }

    /**
     * Creates an engine while the system property holds {@code groups}; {@code null} leaves the
     * property alone. Only an engine of this provider takes its groups from there at this point.
     */
    private static SSLEngine engine(SSLContext context, boolean client, boolean datagram, String groups) {
        String before = System.getProperty(PROPERTY);
        try {
            if (groups != null) {
                System.setProperty(PROPERTY, groups);
            }
            if (client) {
                return context.createSSLEngine("localhost", 4433);
            }
            return datagram ? context.createSSLEngine("localhost", 50000) : context.createSSLEngine();
        } finally {
            restore(before);
        }
    }

    /**
     * A context for one side. The server certificate has an RSA key where (D)TLS 1.2 is tested:
     * there the groups of a client also limit the curve of an ECDSA certificate.
     */
    private static SSLContext context(String provider, boolean datagram, String serverKey) {
        KeyManager[] keyManagers = serverKey == null ? null : TestPki.keyManagers(TestPki.server(serverKey));
        return TestPki.context(datagram ? "DTLS" : "TLS", provider, keyManagers, TestPki.trustRoot());
    }

    private static String serverKey(String protocol) {
        return protocol.endsWith("1.2") ? TestPki.RSA : TestPki.EC;
    }

    /** Engines for all enabled versions; {@code protocol} decides on the family and the certificate. */
    private static EnginePair openPair(String protocol, String clientProvider, String clientGroups,
            String serverProvider, String serverGroups) {
        boolean datagram = datagram(protocol);
        return new EnginePair(
            engine(context(clientProvider, datagram, null), true, datagram, clientGroups),
            engine(context(serverProvider, datagram, serverKey(protocol)), false, datagram, serverGroups), datagram);
    }

    private static EnginePair pair(String protocol, String clientProvider, String clientGroups,
            String serverProvider, String serverGroups) {
        EnginePair pair = openPair(protocol, clientProvider, clientGroups, serverProvider, serverGroups);
        pair.client.setEnabledProtocols(new String[] {protocol});
        return pair;
    }

    /** Two engines of this provider. */
    private static EnginePair pair(String protocol, String clientGroups, String serverGroups) {
        return pair(protocol, "HITLS4J", clientGroups, "HITLS4J", serverGroups);
    }

    /** Runs the handshake, checks the version and that data gets through, and returns the hello messages. */
    private static HelloTrace run(String label, EnginePair pair, String protocol) throws SSLException {
        HelloTrace trace = HelloTrace.attach(pair);
        try {
            pair.handshake();
        } catch (SSLException | AssertionError e) {
            throw new AssertionError(label + ": " + e, e);
        }
        assertEquals(label, protocol, pair.client.getSession().getProtocol());
        assertEquals(label, protocol, pair.server.getSession().getProtocol());
        byte[] data = new byte[700];
        Arrays.fill(data, (byte) 0x6b);
        assertArrayEquals(label, data, pair.transfer(pair.client, data));
        assertArrayEquals(label, data, pair.transfer(pair.server, data));
        return trace.read();
    }

    private static HelloTrace.Hello lastClientHello(HelloTrace trace) {
        return trace.clientHellos.get(trace.clientHellos.size() - 1);
    }

    // ---- defaults ----------------------------------------------------------------------------

    @Test
    public void groupLimitsApplyToClientHellosAndServerChoices() throws Exception {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse("EC keySize < 384, DH keySize < 3072, XDH"));
            for (String protocol : VERSIONS_13) {
                assumeSupported("secp384r1", protocol);
                assumeSupported("ffdhe3072", protocol);
                boolean dtls = datagram(protocol);
                String family = dtls ? "DTLS" : "TLS";
                SSLContext client = TestPki.hitlsContext(family, null,
                    TestPki.trustManagers(TestPki.intermediate(TestPki.RSA).certificate));
                SSLContext server = context("HITLS4J", dtls, TestPki.RSA);
                String configured = "x25519,secp256r1,secp384r1,ffdhe2048,ffdhe3072";
                EnginePair pair = new EnginePair(engine(client, true, dtls, ""),
                    engine(server, false, dtls, configured), dtls);
                pair.client.setEnabledProtocols(new String[] {protocol});
                String[] groups = PlatformApi.getNamedGroups(pair.server.getSSLParameters());
                if (groups != null) {
                    assertArrayEquals(new String[] {"secp384r1", "ffdhe3072"}, groups);
                }
                HelloTrace trace = run(protocol, pair, protocol);
                HelloTrace.Hello hello = trace.clientHellos.get(0);
                for (String name : new String[] {"x25519", X25519_MLKEM768, "secp256r1", "curveSM2", "ffdhe2048"}) {
                    assertFalse(hello.toString(), hello.supportedGroups.contains(name));
                }
                assertTrue(hello.toString(), hello.supportedGroups.contains("ffdhe3072"));
                assertEquals(Collections.singletonList("secp384r1"), hello.keyShares);
                assertEquals("secp384r1", trace.group());
            }
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void explicitGroupsCheckFamiliesAliasesAndHybridComponents() {
        DisabledAlgorithms.Parsed saved = DisabledAlgorithms.currentParsed();
        try {
            checkGroups("EC, DiffieHellman", X25519_MLKEM768, "x25519");
            checkGroups("XDH, DH, EC keySize < 384", "secp384r1", "SecP384r1MLKEM1024");
            checkGroups("XDH keySize < 256, ML-KEM, EC keySize < 384, DH", "secp384r1");
            checkGroups("x25519, secp256r1, sm2p256v1, DiffieHellman keySize < 3072",
                "secp384r1", "SecP384r1MLKEM1024", "brainpoolP256r1", "ffdhe3072");
            checkGroups("EC keySize < 384 & denyAfter 2000-01-01, XDH, DH keySize >= 3072",
                "secp384r1", "SecP384r1MLKEM1024", "ffdhe2048");
            checkGroups("EC keySize < 384 & denyAfter 2099-01-01, XDH, DH, ML-KEM-768",
                "secp256r1", "secp384r1", "SecP384r1MLKEM1024", "brainpoolP256r1", "curveSM2");
        } finally {
            DisabledAlgorithms.parsedForTest(saved);
        }
    }

    @Test
    public void applicationConstraintsCanRejectTheKemFamily() {
        String[] groups = {"x25519", X25519_MLKEM768, "SecP256r1MLKEM768", "SecP384r1MLKEM1024"};
        assertArrayEquals(new String[] {"x25519"},
            HiTlsNamedGroup.permitted(groups, false, new HiTlsEngineTest.RejectAlgorithms("ML-KEM")));
    }

    private static void checkGroups(String rules, String... expected) {
        DisabledAlgorithms.parsedForTest(DisabledAlgorithms.parse(rules));
        SSLParametersImpl params = new SSLParametersImpl(HiTlsFamily.TLS, new String[0], new String[0]);
        params.setNamedGroups(new String[] {X25519_MLKEM768, "x25519", " secp256r1 ", "secp384r1", "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024", "brainpoolP256r1", "curveSM2", "ffdhe2048", "ffdhe3072"});
        List<String> supported = Arrays.asList(HiTlsNamedGroup.supportedNames(false));
        assertArrayEquals(rules, Arrays.stream(expected).filter(supported::contains).toArray(), params.namedGroups);
    }

    @Test
    public void defaultGroupsStartWithTheHybridGroup() throws Exception {
        for (String protocol : VERSIONS_13) {
            assumeSupported(X25519_MLKEM768, protocol);
            List<String> defaults = Arrays.asList(HiTlsNamedGroup.defaultNames(datagram(protocol)));
            assertEquals(protocol, Arrays.asList(X25519_MLKEM768, "x25519", "secp256r1", "secp384r1", "secp521r1"),
                defaults.subList(0, 5));
            assertTrue(protocol + ": " + defaults,
                Arrays.asList(HiTlsNamedGroup.supportedNames(datagram(protocol))).containsAll(defaults));

            HelloTrace trace = run(protocol, pair(protocol, null, null), protocol);
            HelloTrace.Hello hello = trace.clientHellos.get(0);
            assertEquals(protocol, defaults, hello.supportedGroups);
            assertEquals(protocol, Arrays.asList(X25519_MLKEM768, "x25519"), hello.keyShares);
            assertEquals(protocol, X25519_MLKEM768, trace.group());
        }
    }

    /** The groups for one protocol family leave out what openHiTLS uses in the other one only. */
    @Test
    public void supportedGroupsDependOnTheProtocolFamily() {
        List<String> stream = Arrays.asList(HiTlsNamedGroup.supportedNames(false));
        List<String> datagram = Arrays.asList(HiTlsNamedGroup.supportedNames(true));
        assertTrue(stream.toString(), stream.containsAll(datagram));
        assertTrue(datagram.toString(), datagram.containsAll(Arrays.asList("x25519", "secp256r1", "secp384r1")));
        assertFalse(datagram.toString(), datagram.contains("curveSM2"));
    }

    // ---- system property ---------------------------------------------------------------------

    @Test
    public void systemPropertyReplacesTheDefaults() throws Exception {
        for (String protocol : VERSIONS_13) {
            // Quotes, blanks, another spelling and unknown names are all tolerated.
            EnginePair pair = pair(protocol, "\" secp384r1 , X25519,no-such-group ,secp384r1\"", null);
            HelloTrace trace = run(protocol, pair, protocol);
            assertEquals(protocol, Arrays.asList("secp384r1", "x25519"), trace.clientHellos.get(0).supportedGroups);
            assertEquals(protocol, Collections.singletonList("secp384r1"), trace.clientHellos.get(0).keyShares);
            assertEquals(protocol, "secp384r1", trace.group());
        }
        assertFalse("TLS 1.3 needs no second ClientHello",
            run(TLS13, pair(TLS13, "secp384r1", null), TLS13).retried());
    }

    @Test
    public void emptySystemPropertyMeansTheDefaults() {
        String before = System.getProperty(PROPERTY);
        try {
            System.clearProperty(PROPERTY);
            String[] defaults = HiTlsNamedGroup.defaultNames(false);
            for (String value : new String[] {"", "  ", "\"\""}) {
                System.setProperty(PROPERTY, value);
                assertArrayEquals("'" + value + "'", defaults, HiTlsNamedGroup.defaultNames(false));
            }
        } finally {
            restore(before);
        }
    }

    @Test
    public void unknownAndRepeatedNamesAreLeftOut() {
        String[] names = {"no-such-group", "X25519", null, "x448", " secp256r1 ", "x25519", "SECP256R1", ""};
        assertArrayEquals(new String[] {"x25519", "secp256r1"}, HiTlsNamedGroup.select(names, false));
        assertArrayEquals(new String[0], HiTlsNamedGroup.select(new String[] {"no-such-group"}, true));
        assertArrayEquals(new String[0], HiTlsNamedGroup.select(null, false));
    }

    /** A handshake without any group ends before the first message. */
    @Test
    public void handshakeNeedsAGroup() throws Exception {
        for (boolean datagram : new boolean[] {false, true}) {
            for (boolean client : new boolean[] {true, false}) {
                SSLEngine engine = engine(context("HITLS4J", datagram, client ? null : TestPki.EC), client, datagram,
                    "no-such-group,x448");
                engine.setUseClientMode(client);
                try {
                    engine.beginHandshake();
                    fail("The handshake started without a group");
                } catch (SSLHandshakeException e) {
                    assertTrue(e.getMessage(), e.getMessage().contains("named group"));
                    assertTrue(e.getMessage(), e.getMessage().contains(PROPERTY));
                }
            }
        }
    }

    // ---- negotiation -------------------------------------------------------------------------

    /** A server that lacks the groups of the client's key shares asks for another ClientHello. */
    @Test
    public void serverGroupsLeadToHelloRetryRequest() throws Exception {
        for (String protocol : VERSIONS_13) {
            HelloTrace trace = run(protocol, pair(protocol, null, "secp256r1"), protocol);
            assertTrue(protocol, trace.retried());
            assertEquals(protocol, 2, trace.clientHellos.size());
            assertEquals(protocol, Collections.singletonList("secp256r1"), lastClientHello(trace).keyShares);
            assertEquals(protocol, "secp256r1", trace.group());
        }
    }

    /**
     * A hybrid group ahead of the classic ones wins on the server even if the client sent no key
     * share for it; in the order of the server's list a classic group may come first as well.
     */
    @Test
    public void serverPrefersItsFirstKindOfGroup() throws Exception {
        assumeSupported(X25519_MLKEM768, TLS13);
        HelloTrace trace = run("hybrid first", pair(TLS13, "x25519," + X25519_MLKEM768, null), TLS13);
        assertEquals(Collections.singletonList("x25519"), trace.clientHellos.get(0).keyShares);
        assertTrue(trace.retried());
        assertEquals(X25519_MLKEM768, trace.group());

        trace = run("classic first", pair(TLS13, null, "x25519," + X25519_MLKEM768), TLS13);
        assertFalse(trace.retried());
        assertEquals("x25519", trace.group());
    }

    @Test
    public void otherHybridGroups() throws Exception {
        for (String group : new String[] {"SecP256r1MLKEM768", "SecP384r1MLKEM1024"}) {
            for (String protocol : VERSIONS_13) {
                assumeSupported(group, protocol);
                String label = protocol + " " + group;
                String groups = group + ",x25519";
                HelloTrace trace = run(label, pair(protocol, groups, groups), protocol);
                assertEquals(label, Arrays.asList(group, "x25519"), trace.clientHellos.get(0).supportedGroups);
                assertEquals(label, Arrays.asList(group, "x25519"), trace.clientHellos.get(0).keyShares);
                assertEquals(label, group, trace.group());
            }
        }
    }

    @Test
    public void finiteFieldGroup() throws Exception {
        for (String protocol : VERSIONS_13) {
            assumeSupported("ffdhe2048", protocol);
            HelloTrace trace = run(protocol, pair(protocol, "ffdhe2048", null), protocol);
            assertEquals(protocol, Collections.singletonList("ffdhe2048"), trace.clientHellos.get(0).keyShares);
            assertEquals(protocol, "ffdhe2048", trace.group());
        }
    }

    @Test
    public void handshakeFailsWithoutCommonGroup() throws Exception {
        assertNotNull(pair(TLS13, "secp256r1", "secp384r1").handshakeExpectingFailure());
        assertNotNull(pair(DTLS13, "secp256r1", "secp384r1").handshakeExpectingFailure());
        if (supported(X25519_MLKEM768, false)) {
            assertNotNull(pair(TLS13, X25519_MLKEM768, "x25519,secp256r1").handshakeExpectingFailure());
        }
    }

    // ---- (D)TLS 1.2 --------------------------------------------------------------------------

    @Test
    public void groupsOfVersion12() throws Exception {
        for (String protocol : VERSIONS_12) {
            HelloTrace trace = run(protocol + " client", pair(protocol, "secp384r1", null), protocol);
            assertEquals(protocol, Collections.singletonList("secp384r1"), lastClientHello(trace).supportedGroups);
            assertEquals(protocol, "secp384r1", trace.group());

            trace = run(protocol + " server", pair(protocol, null, "secp521r1"), protocol);
            assertEquals(protocol, "secp521r1", trace.group());
        }
    }

    /** Version 1.3 is left out when none of the groups can be used with it. */
    @Test
    public void groupsForVersion12OnlyLeaveVersion13Out() throws Exception {
        String group = "brainpoolP256r1";
        for (String protocol : VERSIONS_12) {
            assumeSupported(group, protocol);
            String protocol13 = datagram(protocol) ? DTLS13 : TLS13;
            EnginePair pair = openPair(protocol, "HITLS4J", group, "HITLS4J", group);
            assertTrue(protocol, Arrays.asList(pair.client.getEnabledProtocols()).contains(protocol13));
            assertTrue(protocol, Arrays.asList(pair.server.getEnabledProtocols()).contains(protocol13));
            HelloTrace trace = run(protocol, pair, protocol);
            assertEquals(protocol, group, trace.group());

            SSLException failure = pair(protocol13, group, group).handshakeExpectingFailure();
            assertTrue(failure.getMessage(), failure.getMessage().contains("No appropriate protocol"));
        }
    }

    /** Without a curve for version 1.2 the client cannot fall back to that version. */
    @Test
    public void groupsWithoutCurveLeaveVersion12Out() throws Exception {
        for (String protocol : VERSIONS_12) {
            for (String groups : new String[] {"ffdhe2048", X25519_MLKEM768}) {
                if (!supported(groups, datagram(protocol))) {
                    continue;
                }
                String label = protocol + " " + groups;
                // The client enables both versions and the server only the older one.
                EnginePair pair = openPair(protocol, "HITLS4J", groups, "HITLS4J", null);
                pair.server.setEnabledProtocols(new String[] {protocol});
                HelloTrace trace = HelloTrace.attach(pair);
                pair.handshakeExpectingFailure();
                HelloTrace.Hello hello = lastClientHello(trace.read());
                assertTrue(label, hello.version13);
                assertEquals(label, Collections.singletonList(groups), hello.supportedGroups);
            }
        }
    }

    /** A cached session is not offered once the groups rule out its version or its cipher suite. */
    @Test
    public void cachedSessionGivesWayToTheGroups() throws Exception {
        SSLContext client = context("HITLS4J", false, null);
        SSLContext server = context("HITLS4J", false, TestPki.RSA);
        run("TLS 1.3 session", new EnginePair(engine(client, true, false, null),
            engine(server, false, false, null), false), TLS13);
        if (supported("brainpoolP256r1", false)
                && !DisabledAlgorithms.disabled("brainpoolP256r1")) {
            HelloTrace trace = run("groups without TLS 1.3", new EnginePair(
                engine(client, true, false, "brainpoolP256r1"),
                engine(server, false, false, "brainpoolP256r1"), false), TLS12);
            assertEquals("brainpoolP256r1", trace.group());
        }

        client = context("HITLS4J", false, null);
        EnginePair first = new EnginePair(engine(client, true, false, null), engine(server, false, false, null),
            false);
        first.client.setEnabledProtocols(new String[] {TLS12});
        run("TLS 1.2 session", first, TLS12);
        assertTrue(first.client.getSession().getCipherSuite(),
            first.client.getSession().getCipherSuite().startsWith("TLS_ECDHE_RSA_"));
        EnginePair second = new EnginePair(engine(client, true, false, "ffdhe2048"),
            engine(server, false, false, null), false);
        second.client.setEnabledProtocols(new String[] {TLS12});
        SSLException failure = second.handshakeExpectingFailure();
        assertTrue(failure.getMessage(), failure.getMessage().contains("No appropriate protocol"));
    }

    // ---- SSLParameters -----------------------------------------------------------------------

    @Test
    public void parametersReportAndTakeNamedGroups() throws Exception {
        assumeTrue("SSLParameters has no named groups before Java 20", hasNamedGroupApi());
        for (String protocol : VERSIONS_13) {
            boolean datagram = datagram(protocol);
            SSLContext context = context("HITLS4J", datagram, TestPki.EC);
            assertArrayEquals(protocol, HiTlsNamedGroup.defaultNames(datagram),
                PlatformApi.getNamedGroups(context.getDefaultSSLParameters()));
            assertArrayEquals(protocol, HiTlsNamedGroup.supportedNames(datagram),
                PlatformApi.getNamedGroups(context.getSupportedSSLParameters()));

            EnginePair pair = pair(protocol, null, null);
            assertArrayEquals(protocol, HiTlsNamedGroup.defaultNames(datagram),
                PlatformApi.getNamedGroups(pair.client.getSSLParameters()));

            SSLParameters parameters = pair.client.getSSLParameters();
            PlatformApi.setNamedGroups(parameters, new String[] {"secp521r1", "x448", "X25519"});
            pair.client.setSSLParameters(parameters);
            String[] expected = {"secp521r1", "x25519"};
            assertArrayEquals(protocol, expected, PlatformApi.getNamedGroups(pair.client.getSSLParameters()));

            // Parameters that say nothing about groups change nothing.
            SSLParameters silent = new SSLParameters();
            silent.setProtocols(new String[] {protocol});
            pair.client.setSSLParameters(silent);
            assertArrayEquals(protocol, expected, PlatformApi.getNamedGroups(pair.client.getSSLParameters()));

            parameters = pair.server.getSSLParameters();
            PlatformApi.setNamedGroups(parameters, new String[] {"x25519", "secp384r1"});
            pair.server.setSSLParameters(parameters);

            HelloTrace trace = run(protocol, pair, protocol);
            assertEquals(protocol, Arrays.asList(expected), trace.clientHellos.get(0).supportedGroups);
            assertEquals(protocol, Collections.singletonList("secp521r1"), trace.clientHellos.get(0).keyShares);
            assertEquals(protocol, Collections.singletonList("x25519"), lastClientHello(trace).keyShares);
            assertEquals(protocol, "x25519", trace.group());
        }
    }

    @Test
    public void parametersWithoutUsableGroupStopTheHandshake() throws Exception {
        assumeTrue("SSLParameters has no named groups before Java 20", hasNamedGroupApi());
        EnginePair pair = pair(TLS13, null, null);
        SSLParameters parameters = pair.client.getSSLParameters();
        PlatformApi.setNamedGroups(parameters, new String[] {"x448"});
        pair.client.setSSLParameters(parameters);
        assertArrayEquals(new String[0], PlatformApi.getNamedGroups(pair.client.getSSLParameters()));
        try {
            pair.client.beginHandshake();
            fail("The handshake started without a group");
        } catch (SSLHandshakeException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("named group"));
        }
    }

    // ---- other implementation ----------------------------------------------------------------

    private static void assumeJdkProvider(String protocol) {
        assumeTrue(JDK + " is not installed", Security.getProvider(JDK) != null);
        try {
            SSLContext context = SSLContext.getInstance(datagram(protocol) ? "DTLS" : "TLS", JDK);
            context.init(null, null, null);
            assumeTrue(Arrays.asList(context.getSupportedSSLParameters().getProtocols()).contains(protocol));
        } catch (Exception e) {
            assumeTrue(protocol + " is not available from " + JDK + ": " + e, false);
        }
    }

    @Test
    public void jdkProviderAgreesOnConfiguredGroupInVersion13() throws Exception {
        assumeJdkProvider(TLS13);
        for (String group : new String[] {"secp384r1", "ffdhe2048"}) {
            HelloTrace trace = run("client " + group, pair(TLS13, "HITLS4J", group, JDK, null), TLS13);
            assertEquals(group, Collections.singletonList(group), trace.clientHellos.get(0).keyShares);
            assertFalse(group, trace.retried());
            assertEquals(group, group, trace.group());
        }
        // SunJSSE sends no key share for secp521r1 of its own accord.
        HelloTrace trace = run("server secp521r1", pair(TLS13, JDK, null, "HITLS4J", "secp521r1"), TLS13);
        assertTrue(trace.retried());
        assertEquals("secp521r1", trace.group());
    }

    @Test
    public void jdkProviderAgreesOnConfiguredGroupInVersion12() throws Exception {
        for (String protocol : VERSIONS_12) {
            if (datagram(protocol) && Security.getProvider(JDK) != null) {
                try {
                    SSLContext.getInstance("DTLS", JDK);
                } catch (Exception e) {
                    continue;
                }
            }
            assumeJdkProvider(protocol);
            HelloTrace trace = run(protocol + " client", pair(protocol, "HITLS4J", "secp384r1", JDK, null), protocol);
            assertEquals(protocol, "secp384r1", trace.group());
            trace = run(protocol + " server", pair(protocol, JDK, null, "HITLS4J", "secp384r1"), protocol);
            assertEquals(protocol, "secp384r1", trace.group());
        }
    }
}
