# Copyright (c) 2026 openHiTLS. All Rights Reserved.
#
# hitls4j is licensed under the Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#
#     http://license.coscl.org.cn/MulanPSL2
#
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
"""A DTLS peer on the NSS of the operating system (libssl3, libnss3 and libnspr4, called through ctypes).
It is the other side of the handshakes in HiTlsNssInteropTest.

    nsspeer.py version
    nsspeer.py client <dbdir> <port> <servername> <min> <max> <groups|default> [client-nickname]
    nsspeer.py server <dbdir> <nickname> <min> <max> <groups|default> [require-client-auth]

Versions are NSS library codes in hex: 0302 = DTLS 1.0, 0303 = DTLS 1.2, 0304 = DTLS 1.3. Groups are IANA
numbers separated by commas. The server prints "LISTENING <port>" once its socket is bound. Either role ends
with one line: "OK ..." with what was negotiated and the application data it got, or "FAIL ...".

Environment: NSSPEER_KEYUPDATE=1 sends a KeyUpdate that asks for one in return after the first exchange and
then exchanges data twice more; NSSPEER_RESEND=1 repeats the first application message until it is answered
(for runs in which datagrams are dropped on purpose).
"""
import ctypes
import os
import socket
import struct
import sys
import time

nspr = ctypes.CDLL("libnspr4.so")
nss = ctypes.CDLL("libnss3.so")
ssl = ctypes.CDLL("libssl3.so")

P = ctypes.c_void_p
I = ctypes.c_int
U = ctypes.c_uint32
S = ctypes.c_char_p
for lib, name, res, args in (
    (nspr, "PR_ImportUDPSocket", P, [I]),
    (nspr, "PR_SetSocketOption", I, [P, P]),
    (nspr, "PR_GetError", I, []),
    (nspr, "PR_ErrorToName", S, [I]),
    (nspr, "PR_Close", I, [P]),
    (nspr, "PR_Read", I, [P, P, I]),
    (nspr, "PR_Write", I, [P, P, I]),
    (nspr, "PR_Poll", I, [P, I, U]),
    (nspr, "PR_MillisecondsToInterval", U, [U]),
    (nspr, "PR_IntervalToMilliseconds", U, [U]),
    (nss, "NSS_Init", I, [S]),
    (nss, "NSS_GetVersion", S, []),
    (nss, "PK11_FindCertFromNickname", P, [S, P]),
    (nss, "PK11_FindKeyByAnyCert", P, [P, P]),
    (ssl, "NSS_SetDomesticPolicy", I, []),
    (ssl, "DTLS_ImportFD", P, [P, P]),
    (ssl, "DTLS_GetHandshakeTimeout", I, [P, P]),
    (ssl, "SSL_VersionRangeSet", I, [P, P]),
    (ssl, "SSL_SetURL", I, [P, S]),
    (ssl, "SSL_OptionSet", I, [P, I, I]),
    (ssl, "SSL_NamedGroupConfig", I, [P, P, ctypes.c_uint]),
    (ssl, "SSL_ConfigServerCert", I, [P, P, P, P, ctypes.c_uint]),
    (ssl, "SSL_ConfigServerSessionIDCache", I, [I, U, U, S]),
    (ssl, "SSL_GetClientAuthDataHook", I, [P, P, P]),
    (ssl, "SSL_ResetHandshake", I, [P, I]),
    (ssl, "SSL_ForceHandshake", I, [P]),
    (ssl, "SSL_GetChannelInfo", I, [P, P, ctypes.c_uint]),
    (ssl, "SSL_PeerCertificate", P, [P]),
    (ssl, "SSL_GetExperimentalAPI", P, [S]),
):
    fn = getattr(lib, name)
    fn.restype = res
    fn.argtypes = args

WOULD_BLOCK = -5998
KEYUPDATE = os.environ.get("NSSPEER_KEYUPDATE") == "1"
RESEND = os.environ.get("NSSPEER_RESEND") == "1"
SSL_REQUEST_CERTIFICATE = 3
SSL_REQUIRE_CERTIFICATE = 10
POINTER_SIZE = ctypes.sizeof(P)
GROUPS = {23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 256: "ffdhe2048", 257: "ffdhe3072",
          258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192", 4587: "SecP256r1MLKEM768",
          4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024"}
SCHEMES = {0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384",
           0x0603: "ecdsa_secp521r1_sha512", 0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384",
           0x0806: "rsa_pss_rsae_sha512", 0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384",
           0x0601: "rsa_pkcs1_sha512", 0x0807: "ed25519"}
VERSIONS = {0x0304: "DTLSv1.3", 0x0303: "DTLSv1.2", 0x0302: "DTLSv1.0"}


def error():
    code = nspr.PR_GetError()
    name = nspr.PR_ErrorToName(code)
    return "%d %s" % (code, name.decode() if name else "?")


def fail(what):
    print("FAIL %s: %s" % (what, error()))
    sys.exit(1)


def check(rc, what):
    if rc != 0:
        fail(what)


def wait_readable(tls, millis):
    desc = ctypes.create_string_buffer(16)
    struct.pack_into("@Phh", desc, 0, tls, 1, 0)  # PRPollDesc with PR_POLL_READ
    nspr.PR_Poll(desc, 1, nspr.PR_MillisecondsToInterval(millis))


def pause(tls):
    """Waits for a datagram, but no longer than NSS wants to wait for its next DTLS timer."""
    timeout = U(0)
    millis = 100
    if ssl.DTLS_GetHandshakeTimeout(tls, ctypes.byref(timeout)) == 0:
        millis = max(1, min(100, nspr.PR_IntervalToMilliseconds(timeout.value)))
    wait_readable(tls, millis)


def retry(tls, call, what, seconds=15):
    """Runs a non-blocking NSS call until it stops reporting PR_WOULD_BLOCK_ERROR."""
    deadline = time.time() + seconds
    while True:
        rc = call()
        if rc >= 0:
            return rc
        if nspr.PR_GetError() != WOULD_BLOCK:
            fail(what)
        if time.time() > deadline:
            print("FAIL %s: timed out" % what)
            sys.exit(1)
        pause(tls)


def wrap(sock, low, high, groups):
    fd = nspr.PR_ImportUDPSocket(sock.detach())
    if not fd:
        fail("PR_ImportUDPSocket")
    option = ctypes.create_string_buffer(64)
    struct.pack_into("=i", option, 0, 0)  # PRSocketOptionData: PR_SockOpt_Nonblocking
    struct.pack_into("=i", option, 8, 1)
    check(nspr.PR_SetSocketOption(fd, option), "PR_SetSocketOption")
    tls = ssl.DTLS_ImportFD(None, fd)
    if not tls:
        fail("DTLS_ImportFD")
    check(ssl.SSL_VersionRangeSet(tls, (ctypes.c_uint16 * 2)(low, high)), "SSL_VersionRangeSet")
    if groups != "default":
        ids = [int(g) for g in groups.split(",")]
        check(ssl.SSL_NamedGroupConfig(tls, (ctypes.c_int * len(ids))(*ids), len(ids)), "SSL_NamedGroupConfig")
    return tls


def channel_info(tls):
    """SSLChannelInfo, which has grown over the NSS versions; NSS refuses a length beyond its own."""
    for size in range(160, 104, -4):
        info = ctypes.create_string_buffer(size)
        if ssl.SSL_GetChannelInfo(tls, info, size) == 0:
            return info
    fail("SSL_GetChannelInfo")


def describe(tls):
    info = channel_info(tls)
    version, suite = struct.unpack_from("=HH", info, 4)
    # After sessionID[32], which ends at 64, comes a pointer and then fields of four bytes each.
    fields = 64 + POINTER_SIZE
    group, = struct.unpack_from("=i", info, fields + 16)  # keaGroup
    scheme, = struct.unpack_from("=i", info, fields + 32)  # signatureScheme
    peer = ssl.SSL_PeerCertificate(tls)
    subject = "-"
    if peer:
        # CERTCertificate starts with the arena, then subjectName.
        subject = ctypes.cast(P.from_address(peer + POINTER_SIZE).value, S).value.decode()
    return "version=%s cipher=0x%04x group=%s peer-signature=%s peer=\"%s\"" % (
        VERSIONS.get(version, hex(version)), suite, GROUPS.get(group, group),
        SCHEMES.get(scheme, hex(scheme)), subject)


def read_some(tls, seconds):
    """One application record, or None when none arrived in time. NSS runs its DTLS timers in PR_Read."""
    buf = ctypes.create_string_buffer(4096)
    deadline = time.time() + seconds
    while True:
        n = nspr.PR_Read(tls, buf, 4096)
        if n > 0:
            return buf.raw[:n]
        if n == 0:
            print("FAIL PR_Read: end of stream")
            sys.exit(1)
        if nspr.PR_GetError() != WOULD_BLOCK:
            fail("PR_Read")
        if time.time() > deadline:
            return None
        pause(tls)


def ssl_write(tls, data):
    return nspr.PR_Write(tls, data, len(data))


def ping(tls, text):
    data = text.encode()
    for _ in range(10 if RESEND else 1):
        retry(tls, lambda: ssl_write(tls, data), "PR_Write")
        reply = read_some(tls, 1.5 if RESEND else 15)
        if reply is not None:
            return reply
    print("FAIL no reply to %r" % text)
    sys.exit(1)


def echo(tls):
    got = read_some(tls, 15)
    if got is None:
        print("FAIL no application data")
        sys.exit(1)
    data = b"echo " + got
    retry(tls, lambda: ssl_write(tls, data), "PR_Write")
    return got


def key_update(tls):
    address = ssl.SSL_GetExperimentalAPI(b"SSL_KeyUpdate")
    if not address:
        fail("SSL_GetExperimentalAPI(SSL_KeyUpdate)")
    check(ctypes.CFUNCTYPE(I, P, I)(address)(tls, 1), "SSL_KeyUpdate")


def finish(tls):
    """Stays for a moment, so that NSS acknowledges what still arrives, and closes."""
    time.sleep(0.3)
    wait_readable(tls, 200)
    nspr.PR_Close(tls)


def client(args):
    dbdir, port, name, low, high, groups = args[:6]
    check(nss.NSS_Init(("sql:" + dbdir).encode()), "NSS_Init")
    check(ssl.NSS_SetDomesticPolicy(), "NSS_SetDomesticPolicy")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(("127.0.0.1", int(port)))
    tls = wrap(sock, int(low, 16), int(high, 16), groups)
    check(ssl.SSL_SetURL(tls, name.encode()), "SSL_SetURL")
    if len(args) > 6:
        nickname = ctypes.create_string_buffer(args[6].encode())
        hook = ctypes.cast(ssl.NSS_GetClientAuthData, P)
        check(ssl.SSL_GetClientAuthDataHook(tls, hook, ctypes.cast(nickname, P)), "SSL_GetClientAuthDataHook")
    check(ssl.SSL_ResetHandshake(tls, 0), "SSL_ResetHandshake")
    retry(tls, lambda: ssl.SSL_ForceHandshake(tls), "handshake")
    line = describe(tls)
    reply = ping(tls, "ping from nss")
    more = ""
    if KEYUPDATE:
        key_update(tls)
        more = " key-update=sent reply2=%r" % ping(tls, "ping 2 from nss").decode()
        read_some(tls, 0.3)  # lets NSS take the KeyUpdate of the peer and acknowledge it
        more += " reply3=%r" % ping(tls, "ping 3 from nss").decode()
    print("OK %s reply=%r%s" % (line, reply.decode(), more))
    finish(tls)


def server(args):
    dbdir, nickname, low, high, groups = args[:5]
    check(nss.NSS_Init(("sql:" + dbdir).encode()), "NSS_Init")
    check(ssl.NSS_SetDomesticPolicy(), "NSS_SetDomesticPolicy")
    check(ssl.SSL_ConfigServerSessionIDCache(0, 0, 0, None), "SSL_ConfigServerSessionIDCache")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    print("LISTENING %d" % sock.getsockname()[1])
    sock.settimeout(20)
    _, peer = sock.recvfrom(65536, socket.MSG_PEEK)
    sock.connect(peer)
    tls = wrap(sock, int(low, 16), int(high, 16), groups)
    cert = nss.PK11_FindCertFromNickname(nickname.encode(), None)
    if not cert:
        fail("PK11_FindCertFromNickname")
    key = nss.PK11_FindKeyByAnyCert(cert, None)
    if not key:
        fail("PK11_FindKeyByAnyCert")
    check(ssl.SSL_ConfigServerCert(tls, cert, key, None, 0), "SSL_ConfigServerCert")
    if len(args) > 5:
        check(ssl.SSL_OptionSet(tls, SSL_REQUEST_CERTIFICATE, 1), "SSL_REQUEST_CERTIFICATE")
        check(ssl.SSL_OptionSet(tls, SSL_REQUIRE_CERTIFICATE, 1), "SSL_REQUIRE_CERTIFICATE")
    check(ssl.SSL_ResetHandshake(tls, 1), "SSL_ResetHandshake")
    retry(tls, lambda: ssl.SSL_ForceHandshake(tls), "handshake")
    line = describe(tls)
    got = echo(tls)
    more = ""
    if KEYUPDATE:
        key_update(tls)
        more = " key-update=sent got2=%r" % echo(tls).decode()
        more += " got3=%r" % echo(tls).decode()
    print("OK %s got=%r%s" % (line, got.decode(), more))
    finish(tls)


if len(sys.argv) == 2 and sys.argv[1] == "version":
    print("NSS %s" % nss.NSS_GetVersion().decode())
elif len(sys.argv) >= 8 and sys.argv[1] == "client":
    client(sys.argv[2:])
elif len(sys.argv) >= 7 and sys.argv[1] == "server":
    server(sys.argv[2:])
else:
    print(__doc__)
    sys.exit(2)
