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

/*
 * JNI glue between org.openhitls.crypto.core.TlsNative and the openHiTLS protocol stack: TLS, DTLS,
 * TLCP (GB/T 38636-2020) and DTLCP (GM/T 0128-2023).
 *
 * Each connection owns a HITLS_Ctx and a custom BSL_UIO that never touches a socket:
 *  - the read callback serves the network bytes handed in by the JNI call in progress;
 *  - the write callback appends to a queue that Java drains afterwards.
 * Java callbacks (trust decision, certificate selection, ALPN, SNI, new session) run on the
 * calling thread while a JNI call is in progress; the JNIEnv is stored in the connection for
 * that period only.
 */

#include <jni.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bsl_err.h"
#include "bsl_errno.h"
#include "bsl_list.h"
#include "bsl_sal.h"
#include "bsl_uio.h"
#include "crypt_eal_init.h"
#include "hitls.h"
#include "hitls_alpn.h"
#include "hitls_cert.h"
#include "hitls_cert_init.h"
#include "hitls_cert_type.h"
#include "hitls_config.h"
#include "hitls_crypt_init.h"
#include "hitls_debug.h"
#include "hitls_error.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_types.h"
#include "hitls_pki_x509.h"
#include "hitls_psk.h"
#include "hitls_session.h"
#include "hitls_sni.h"
#include "hitls_type.h"

#include "org_openhitls_crypto_core_TlsNative.h"

#define STATUS_OK org_openhitls_crypto_core_TlsNative_STATUS_OK
#define STATUS_WANT_READ org_openhitls_crypto_core_TlsNative_STATUS_WANT_READ
#define STATUS_WANT_WRITE org_openhitls_crypto_core_TlsNative_STATUS_WANT_WRITE
#define STATUS_CLOSED org_openhitls_crypto_core_TlsNative_STATUS_CLOSED

#define CLIENT_AUTH_NONE org_openhitls_crypto_core_TlsNative_CLIENT_AUTH_NONE
#define CLIENT_AUTH_OPTIONAL org_openhitls_crypto_core_TlsNative_CLIENT_AUTH_OPTIONAL
#define CLIENT_AUTH_REQUIRED org_openhitls_crypto_core_TlsNative_CLIENT_AUTH_REQUIRED

#define VERIFY_OK org_openhitls_crypto_core_TlsNative_VERIFY_OK
#define VERIFY_EXPIRED org_openhitls_crypto_core_TlsNative_VERIFY_EXPIRED
#define VERIFY_REVOKED org_openhitls_crypto_core_TlsNative_VERIFY_REVOKED
#define VERIFY_UNKNOWN_CA org_openhitls_crypto_core_TlsNative_VERIFY_UNKNOWN_CA

#define ALPN_NO_ACK org_openhitls_crypto_core_TlsNative_ALPN_NO_ACK

#define SNI_ACCEPT org_openhitls_crypto_core_TlsNative_SNI_ACCEPT
#define SNI_NO_ACK org_openhitls_crypto_core_TlsNative_SNI_NO_ACK

#define ALERT_NONE (-1)
#define ALERT_LEVEL_FATAL_VALUE 2
#define ALERT_HANDSHAKE_FAILURE_VALUE 40
#define ALERT_INTERNAL_ERROR_VALUE 80
#define ALERT_UNRECOGNIZED_NAME 112
#define EXTENSION_SERVER_NAME 0
#define EXTENSION_SIGNATURE_ALGORITHMS 13
#define EXTENSION_SIGNATURE_ALGORITHMS_CERT 50
#define SERVER_NAME_TYPE_HOST 0

/* IPv4 header (20) + UDP header (8): what a UDP transport adds to every datagram. */
#define DATAGRAM_MTU_OVERHEAD 28
#define DEFAULT_DATAGRAM_MTU (1500 - DATAGRAM_MTU_OVERHEAD)
#define MAX_PEER_ADDRESS_LEN 64
#define MAX_PLAINTEXT_LEN 16384
/* An idle outbound queue larger than this is released instead of being kept for reuse. */
#define OUT_QUEUE_KEEP_LIMIT (64 * 1024)
#define MAX_CIPHER_SUITES 256
#define MAX_SIGNATURE_SCHEMES 64

#define TLS_RECORD_HEADER_LEN 5
/* DTLS record layout, RFC 6347 section 4.1 and 4.2.2. */
#define DTLS_RECORD_HEADER_LEN 13
#define DTLS_HANDSHAKE_HEADER_LEN 12
/* The first byte of a DTLS 1.3 ciphertext record is 001xxxxx, above every content type. */
#define DTLS13_CIPHERTEXT_FIRST_BYTE 0x20
#define REC_HANDSHAKE 22
#define HS_CLIENT_HELLO 1
#define HS_SERVER_HELLO 2
#define HS_HELLO_VERIFY_REQUEST 3
#define HS_NEW_SESSION_TICKET 4
#define HS_CERTIFICATE_REQUEST 13
#define CERT_TYPE_RSA_SIGN 1
#define CERT_TYPE_ECDSA_SIGN 64
#define TLS_HANDSHAKE_HEADER_LEN 4
#define DTLS10_VERSION_MAJOR 0xfe
#define DTLS10_VERSION_MINOR 0xff
/* Both bytes of the DTLCP version 0x0101. */
#define DTLCP_VERSION_BYTE 0x01
/* How often the flight that ended a DTLS 1.2 or DTLCP handshake is sent again; a peer gives up earlier. */
#define LAST_FLIGHT_REPEAT_LIMIT 12

typedef struct Datagram {
    struct Datagram *next;
    uint32_t len;
    uint8_t data[];
} Datagram;

typedef struct {
    HITLS_Ctx *ctx;
    BSL_UIO *uio;
    bool isClient;
    /* Records travel in datagrams: DTLS or DTLCP. */
    bool isDtls;
    /* TLCP or DTLCP. */
    bool isTlcp;
    bool retransmissionsDisabled;

    /* Valid only while a JNI call that may reach Java callbacks is in progress. */
    JNIEnv *env;
    jobject callbacks;
    /* Exception raised by a callback, kept as a global reference until the call returns. */
    jthrowable pendingException;

    /* Network input of the JNI call in progress. */
    const uint8_t *in;
    uint32_t inLen;
    uint32_t inOff;

    /* Outbound byte stream (TLS). */
    uint8_t *out;
    uint32_t outOff;
    uint32_t outLen;
    uint32_t outCap;

    /* Outbound datagrams (DTLS). */
    Datagram *dgramHead;
    Datagram *dgramTail;
    /* How many datagrams the stack has written so far. */
    uint32_t dgramWritten;
    /* The HelloVerifyRequest a server sent last, kept until it sends anything else. */
    Datagram *helloVerify;
    /* DTLS 1.2 and DTLCP: the flight that ended the handshake, if this side sent it; see KeepLastFlight. */
    Datagram *lastFlight;
    uint32_t lastFlightRepeats;
    /* The peer is sending its Finished again, and whether the stack has answered that. */
    bool peerRepeatsFinished;
    bool finishedAnswered;

    /* Scratch copies of heap ByteBuffer contents. */
    uint8_t *inScratch;
    uint32_t inScratchCap;
    uint8_t *plainScratch;
    uint32_t plainScratchCap;

    uint32_t mtu;
    uint8_t peerAddress[MAX_PEER_ADDRESS_LEN];
    uint32_t peerAddressLen;

    int32_t alertSent;
    int32_t alertReceived;
    /* The peer ended the connection with a fatal alert. */
    bool fatalAlertReceived;
    /* What Java decided about the server_name of the ClientHello being processed. */
    int32_t sniDecision;
    /* (D)TLS 1.2 certificate_types further restricts the shared signature schemes. */
    bool excludeRsaSign;
    bool excludeEcdsaSign;
} TlsConn;

static jclass g_sslExceptionClass = NULL;
static jclass g_sslHandshakeExceptionClass = NULL;
static jclass g_byteArrayClass = NULL;
static jmethodID g_verifyMethod = NULL;
static jmethodID g_selectCertMethod = NULL;
static jmethodID g_selectAlpnMethod = NULL;
static jmethodID g_serverNameMethod = NULL;
static jmethodID g_peerSchemesMethod = NULL;
static jmethodID g_ticketMethod = NULL;
static jmethodID g_findSessionMethod = NULL;
static jmethodID g_newSessionMethod = NULL;
static BSL_UIO_Method *g_streamMethod = NULL;
static BSL_UIO_Method *g_datagramMethod = NULL;

/* ---- exceptions ------------------------------------------------------------------------- */

static void ThrowByName(JNIEnv *env, const char *className, const char *message)
{
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    jclass cls = (*env)->FindClass(env, className);
    if (cls != NULL) {
        (*env)->ThrowNew(env, cls, message);
        (*env)->DeleteLocalRef(env, cls);
    }
}

static void ThrowSsl(JNIEnv *env, bool handshake, const char *message)
{
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    jclass cls = handshake ? g_sslHandshakeExceptionClass : g_sslExceptionClass;
    if (cls == NULL) {
        ThrowByName(env, "java/lang/IllegalStateException", message);
        return;
    }
    (*env)->ThrowNew(env, cls, message);
}

static void ThrowOutOfMemory(JNIEnv *env)
{
    ThrowByName(env, "java/lang/OutOfMemoryError", "native memory allocation failed");
}

static const char *AlertName(int32_t alert)
{
    switch (alert) {
        case 0: return "close_notify";
        case 10: return "unexpected_message";
        case 20: return "bad_record_mac";
        case 22: return "record_overflow";
        case 40: return "handshake_failure";
        case 42: return "bad_certificate";
        case 43: return "unsupported_certificate";
        case 44: return "certificate_revoked";
        case 45: return "certificate_expired";
        case 46: return "certificate_unknown";
        case 47: return "illegal_parameter";
        case 48: return "unknown_ca";
        case 49: return "access_denied";
        case 50: return "decode_error";
        case 51: return "decrypt_error";
        case 70: return "protocol_version";
        case 71: return "insufficient_security";
        case 80: return "internal_error";
        case 86: return "inappropriate_fallback";
        case 90: return "user_canceled";
        case 100: return "no_renegotiation";
        case 109: return "missing_extension";
        case 110: return "unsupported_extension";
        case 112: return "unrecognized_name";
        case 113: return "bad_certificate_status_response";
        case 115: return "unknown_psk_identity";
        case 116: return "certificate_required";
        case 120: return "no_application_protocol";
        default: return "unknown";
    }
}

static void ThrowHitlsError(JNIEnv *env, const TlsConn *conn, const char *operation, int32_t ret, bool handshake)
{
    char message[256];
    int len = snprintf(message, sizeof(message), "%s failed: openHiTLS error 0x%08x", operation, (unsigned int)ret);
    if (conn != NULL && len > 0 && (size_t)len < sizeof(message)) {
        if (conn->alertReceived != ALERT_NONE) {
            (void)snprintf(message + len, sizeof(message) - (size_t)len, ", received alert %s(%d)",
                AlertName(conn->alertReceived), (int)conn->alertReceived);
        } else if (conn->alertSent != ALERT_NONE) {
            (void)snprintf(message + len, sizeof(message) - (size_t)len, ", sent alert %s(%d)",
                AlertName(conn->alertSent), (int)conn->alertSent);
        }
    }
    BSL_ERR_ClearError();
    ThrowSsl(env, handshake, message);
}

/* Moves a pending Java exception out of the way so that native code can keep running. */
static void StashException(TlsConn *conn)
{
    JNIEnv *env = conn->env;
    if (env == NULL || !(*env)->ExceptionCheck(env)) {
        return;
    }
    jthrowable ex = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    if (ex == NULL) {
        return;
    }
    if (conn->pendingException == NULL) {
        conn->pendingException = (jthrowable)(*env)->NewGlobalRef(env, ex);
    }
    (*env)->DeleteLocalRef(env, ex);
}

/* Rethrows what StashException kept. Returns true if an exception is now pending. */
static bool RethrowStashed(JNIEnv *env, TlsConn *conn)
{
    if (conn->pendingException == NULL) {
        return false;
    }
    jthrowable ex = conn->pendingException;
    conn->pendingException = NULL;
    if (!(*env)->ExceptionCheck(env)) {
        (*env)->Throw(env, ex);
    }
    (*env)->DeleteGlobalRef(env, ex);
    BSL_ERR_ClearError();
    return true;
}

/* ---- buffers ---------------------------------------------------------------------------- */

static bool EnsureScratch(uint8_t **buf, uint32_t *cap, uint32_t need)
{
    if (*cap >= need) {
        return true;
    }
    uint8_t *newBuf = (uint8_t *)realloc(*buf, need);
    if (newBuf == NULL) {
        return false;
    }
    *buf = newBuf;
    *cap = need;
    return true;
}

static bool OutQueueAppend(TlsConn *conn, const uint8_t *data, uint32_t len)
{
    if (len == 0) {
        return true;
    }
    if (conn->outLen == 0) {
        conn->outOff = 0;
    }
    if (conn->outOff > 0 && (uint64_t)conn->outOff + conn->outLen + len > conn->outCap) {
        memmove(conn->out, conn->out + conn->outOff, conn->outLen);
        conn->outOff = 0;
    }
    uint64_t need = (uint64_t)conn->outOff + conn->outLen + len;
    if (need > INT32_MAX) {
        return false;
    }
    if (need > conn->outCap) {
        uint64_t newCap = conn->outCap == 0 ? 4096 : conn->outCap;
        while (newCap < need) {
            newCap *= 2;
        }
        uint8_t *newBuf = (uint8_t *)realloc(conn->out, (size_t)newCap);
        if (newBuf == NULL) {
            return false;
        }
        conn->out = newBuf;
        conn->outCap = (uint32_t)newCap;
    }
    memcpy(conn->out + conn->outOff + conn->outLen, data, len);
    conn->outLen += len;
    return true;
}

/*
 * A configuration made by HITLS_CFG_NewDTLSConfig also admits DTLCP when the library is built with
 * it, and a server then answers the first ClientHello under the DTLCP version (0x0101), both in
 * the record header and in HelloVerifyRequest.server_version. OpenSSL drops such a record and NSS
 * rejects the message, so a DTLS 1.2 handshake with either never gets past the cookie exchange.
 * A DTLS connection of this provider does not offer DTLCP, so the records its server sends before
 * the version is negotiated get the version RFC 6347, section 4.2.1 asks for: DTLS 1.0. The
 * HelloVerifyRequest is not part of the handshake transcript, nothing else depends on the value.
 * A DTLCP connection keeps 0x0101, which is its own version.
 */
static void UseDtlsVersionBeforeNegotiation(uint8_t *data, uint32_t len)
{
    uint32_t at = 0;
    while (len - at >= DTLS_RECORD_HEADER_LEN) {
        uint8_t *record = data + at;
        if (record[0] >= DTLS13_CIPHERTEXT_FIRST_BYTE) {
            return;
        }
        uint32_t recordLen = ((uint32_t)record[11] << 8) | record[12];
        if (recordLen > len - at - DTLS_RECORD_HEADER_LEN) {
            return;
        }
        bool firstEpoch = record[3] == 0 && record[4] == 0;
        if (firstEpoch && record[1] == DTLCP_VERSION_BYTE && record[2] == DTLCP_VERSION_BYTE) {
            record[1] = DTLS10_VERSION_MAJOR;
            record[2] = DTLS10_VERSION_MINOR;
            /* server_version opens the message; it is in this record when the fragment starts at 0. */
            uint8_t *message = record + DTLS_RECORD_HEADER_LEN;
            if (record[0] == REC_HANDSHAKE && recordLen >= DTLS_HANDSHAKE_HEADER_LEN + 2 &&
                message[0] == HS_HELLO_VERIFY_REQUEST && message[6] == 0 && message[7] == 0 && message[8] == 0 &&
                message[DTLS_HANDSHAKE_HEADER_LEN] == DTLCP_VERSION_BYTE &&
                message[DTLS_HANDSHAKE_HEADER_LEN + 1] == DTLCP_VERSION_BYTE) {
                message[DTLS_HANDSHAKE_HEADER_LEN] = DTLS10_VERSION_MAJOR;
                message[DTLS_HANDSHAKE_HEADER_LEN + 1] = DTLS10_VERSION_MINOR;
            }
        }
        at += DTLS_RECORD_HEADER_LEN + recordLen;
    }
}

static Datagram *DatagramNew(const uint8_t *data, uint32_t len)
{
    Datagram *node = (Datagram *)malloc(sizeof(Datagram) + len);
    if (node == NULL) {
        return NULL;
    }
    node->next = NULL;
    node->len = len;
    memcpy(node->data, data, len);
    return node;
}

static void DatagramEnqueue(TlsConn *conn, Datagram *node)
{
    if (conn->dgramTail == NULL) {
        conn->dgramHead = node;
    } else {
        conn->dgramTail->next = node;
    }
    conn->dgramTail = node;
}

/* True if the datagram starts with a record of the first epoch that opens with this handshake message. */
static bool StartsWithPlainHandshake(const uint8_t *data, uint32_t len, uint8_t type)
{
    return len >= DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN && data[0] == REC_HANDSHAKE &&
        data[3] == 0 && data[4] == 0 && data[DTLS_RECORD_HEADER_LEN] == type;
}

static bool DatagramAppend(TlsConn *conn, const uint8_t *data, uint32_t len)
{
    Datagram *node = DatagramNew(data, len);
    if (node == NULL) {
        return false;
    }
    if (!conn->isClient) {
        if (!conn->isTlcp) {
            UseDtlsVersionBeforeNegotiation(node->data, len);
        }
        free(conn->helloVerify);
        /* Without memory for the copy the request is simply not repeated. */
        conn->helloVerify = !conn->retransmissionsDisabled &&
            StartsWithPlainHandshake(node->data, len, HS_HELLO_VERIFY_REQUEST) ? DatagramNew(node->data, len) : NULL;
    }
    DatagramEnqueue(conn, node);
    conn->dgramWritten++;
    return true;
}

/*
 * A client that misses the HelloVerifyRequest sends its ClientHello again and expects another
 * HelloVerifyRequest: the server keeps no timer for this message (RFC 6347, section 4.2.4). A
 * server of openHiTLS whose highest version is DTLS 1.3 handles the repeated ClientHello by the
 * rules of DTLS 1.3 as long as no version is negotiated, which drop it as an old message, so a
 * DTLS 1.2 client never gets its cookie. If the stack stays silent on such a ClientHello, the
 * HelloVerifyRequest is sent again as it was. It keeps its record sequence number: the stack goes
 * on counting from there, and a client that did get the first one discards this one as a duplicate.
 */
static void RepeatHelloVerifyRequest(TlsConn *conn)
{
    const Datagram *sent = conn->helloVerify;
    if (sent == NULL || conn->in == NULL || conn->inOff == 0 ||
        !StartsWithPlainHandshake(conn->in, conn->inLen, HS_CLIENT_HELLO)) {
        return;
    }
    /* The ClientHello that was answered has the message_seq of the answer; one answer for its first fragment. */
    const uint8_t *hello = conn->in + DTLS_RECORD_HEADER_LEN;
    const uint8_t *answer = sent->data + DTLS_RECORD_HEADER_LEN;
    bool sameMessage = hello[4] == answer[4] && hello[5] == answer[5];
    bool firstFragment = hello[6] == 0 && hello[7] == 0 && hello[8] == 0;
    if (!sameMessage || !firstFragment) {
        return;
    }
    Datagram *again = DatagramNew(sent->data, sent->len);
    if (again != NULL) {
        DatagramEnqueue(conn, again);
    }
}

static void DatagramListFree(Datagram *node)
{
    while (node != NULL) {
        Datagram *next = node->next;
        free(node);
        node = next;
    }
}

/* Copies a list of datagrams; NULL if there is nothing to copy or no memory for all of it. */
static Datagram *DatagramListCopy(const Datagram *node)
{
    Datagram *head = NULL;
    Datagram **link = &head;
    for (; node != NULL; node = node->next) {
        *link = DatagramNew(node->data, node->len);
        if (*link == NULL) {
            DatagramListFree(head);
            return NULL;
        }
        link = &(*link)->next;
    }
    return head;
}

static void DropLastFlight(TlsConn *conn)
{
    DatagramListFree(conn->lastFlight);
    conn->lastFlight = NULL;
    conn->peerRepeatsFinished = false;
}

/*
 * The flight that ends a DTLS 1.2 handshake is not acknowledged: the side that sent it sends it
 * again when the peer repeats its own last flight (RFC 6347, section 4.2.4). openHiTLS answers a
 * repeated Finished only while the timer of its handshake flights has not run out. That timer was
 * started with the flight before the last one and has the initial value the RFC recommends, so a
 * peer that waits as long before it repeats anything finds its Finished dropped, and if it has
 * lost the last flight it never completes its handshake. The datagrams of that flight are
 * therefore kept and sent again as they were: for the peer that is the flight it has been waiting
 * for, or a duplicate of it. DTLCP has the flights and the timer of DTLS 1.2, so it is the same there.
 */
static void KeepLastFlight(TlsConn *conn, const Datagram *queuedBefore)
{
    if (!conn->isDtls || conn->retransmissionsDisabled) {
        return;
    }
    uint16_t version = 0;
    if (HITLS_GetNegotiatedVersion(conn->ctx, &version) != HITLS_SUCCESS) {
        BSL_ERR_ClearError();
        return;
    }
    if (version != HITLS_VERSION_DTLS12 && version != HITLS_VERSION_TLCP_DTLCP11) {
        return;
    }
    DropLastFlight(conn);
    /* What the stack wrote in the call that completed the handshake: the server's flight of a full
     * handshake, the client's of a resumed one. Without memory for the copy nothing is repeated. */
    conn->lastFlight = DatagramListCopy(queuedBefore == NULL ? conn->dgramHead : queuedBefore->next);
    conn->lastFlightRepeats = 0;
}

/*
 * True if the datagram holds a handshake record of the epoch that began with the ChangeCipherSpec
 * of the handshake. Once the handshake is over that is the Finished of the peer again.
 */
static bool HasProtectedHandshake(const uint8_t *data, uint32_t len)
{
    uint32_t at = 0;
    while (len - at >= DTLS_RECORD_HEADER_LEN) {
        const uint8_t *record = data + at;
        uint32_t recordLen = ((uint32_t)record[11] << 8) | record[12];
        if (record[0] >= DTLS13_CIPHERTEXT_FIRST_BYTE || recordLen > len - at - DTLS_RECORD_HEADER_LEN) {
            return false;
        }
        if (record[0] == REC_HANDSHAKE && record[3] == 0 && record[4] == 1) {
            return true;
        }
        at += DTLS_RECORD_HEADER_LEN + recordLen;
    }
    return false;
}

/* Before a read after the handshake: notes a peer that is sending its Finished again. */
static void WatchForRepeatedFinished(TlsConn *conn)
{
    if (conn->lastFlight != NULL && conn->in != NULL && HasProtectedHandshake(conn->in, conn->inLen)) {
        conn->peerRepeatsFinished = true;
        conn->finishedAnswered = false;
    }
}

/* After a read: sends the last flight again if the stack went through such a datagram in silence. */
static void AnswerRepeatedFinished(TlsConn *conn, bool applicationData, bool stackWrote)
{
    if (conn->lastFlight == NULL) {
        return;
    }
    if (applicationData) {
        /* The peer is past its handshake, so it has the flight. */
        DropLastFlight(conn);
        return;
    }
    if (!conn->peerRepeatsFinished) {
        return;
    }
    conn->finishedAnswered = conn->finishedAnswered || stackWrote;
    bool pending = false;
    if (HITLS_ReadHasPending(conn->ctx, &pending) == HITLS_SUCCESS && pending) {
        /* The stack takes one record per read and has not seen all of the datagram yet. */
        return;
    }
    conn->peerRepeatsFinished = false;
    if (conn->finishedAnswered) {
        return;
    }
    Datagram *again = DatagramListCopy(conn->lastFlight);
    while (again != NULL) {
        Datagram *next = again->next;
        again->next = NULL;
        DatagramEnqueue(conn, again);
        again = next;
    }
    if (++conn->lastFlightRepeats >= LAST_FLIGHT_REPEAT_LIMIT) {
        DropLastFlight(conn);
    }
}

static void DatagramPop(TlsConn *conn)
{
    Datagram *node = conn->dgramHead;
    if (node == NULL) {
        return;
    }
    conn->dgramHead = node->next;
    if (conn->dgramHead == NULL) {
        conn->dgramTail = NULL;
    }
    free(node);
}

/* Resolves a (direct buffer | array) pair to the address of a direct buffer region. */
static uint8_t *DirectRegion(JNIEnv *env, jobject direct, jint off, jint len)
{
    uint8_t *base = (uint8_t *)(*env)->GetDirectBufferAddress(env, direct);
    jlong capacity = (*env)->GetDirectBufferCapacity(env, direct);
    if (base == NULL || off < 0 || len < 0 || (jlong)off + (jlong)len > capacity) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "invalid direct buffer region");
        return NULL;
    }
    return base + off;
}

/* Publishes the network input of this call to the UIO read callback. */
static bool SetInbound(JNIEnv *env, TlsConn *conn, jobject direct, jbyteArray array, jint off, jint len)
{
    conn->in = NULL;
    conn->inLen = 0;
    conn->inOff = 0;
    if (len <= 0) {
        return true;
    }
    if (array != NULL) {
        if (!EnsureScratch(&conn->inScratch, &conn->inScratchCap, (uint32_t)len)) {
            ThrowOutOfMemory(env);
            return false;
        }
        (*env)->GetByteArrayRegion(env, array, off, len, (jbyte *)conn->inScratch);
        if ((*env)->ExceptionCheck(env)) {
            return false;
        }
        conn->in = conn->inScratch;
    } else if (direct != NULL) {
        conn->in = DirectRegion(env, direct, off, len);
        if (conn->in == NULL) {
            return false;
        }
    } else {
        ThrowByName(env, "java/lang/IllegalArgumentException", "missing source buffer");
        return false;
    }
    conn->inLen = (uint32_t)len;
    return true;
}

static void ClearInbound(TlsConn *conn)
{
    conn->in = NULL;
    conn->inLen = 0;
    conn->inOff = 0;
}

static void EnterCall(TlsConn *conn, JNIEnv *env, jobject callbacks)
{
    conn->env = env;
    conn->callbacks = callbacks;
    conn->alertSent = ALERT_NONE;
    conn->alertReceived = ALERT_NONE;
}

static void LeaveCall(TlsConn *conn)
{
    conn->env = NULL;
    conn->callbacks = NULL;
}

static jlong PackResult(int32_t status, uint32_t consumed, uint32_t produced)
{
    return (jlong)(((uint64_t)produced << 40) | ((uint64_t)consumed << 8) | ((uint64_t)status & 0xff));
}

/* Maps an openHiTLS return value to a status code, or throws. Returns -1 after throwing. */
static int32_t ResultStatus(JNIEnv *env, TlsConn *conn, const char *operation, int32_t ret, bool handshake)
{
    if (RethrowStashed(env, conn)) {
        return -1;
    }
    switch (ret) {
        case HITLS_SUCCESS:
            return STATUS_OK;
        case HITLS_REC_NORMAL_RECV_BUF_EMPTY:
        case HITLS_REC_NORMAL_RECV_UNEXPECT_MSG:
        case HITLS_REC_NORMAL_RECV_DISORDER_MSG:
            if (conn->fatalAlertReceived) {
                /* The stack reports the alert record like any other record it consumed. */
                ThrowHitlsError(env, conn, operation, HITLS_CM_LINK_FATAL_ALERTED, handshake);
                return -1;
            }
            BSL_ERR_ClearError();
            return STATUS_WANT_READ;
        case HITLS_REC_NORMAL_IO_BUSY:
            BSL_ERR_ClearError();
            return STATUS_WANT_WRITE;
        case HITLS_CM_LINK_CLOSED:
            BSL_ERR_ClearError();
            return STATUS_CLOSED;
        default:
            ThrowHitlsError(env, conn, operation, ret, handshake);
            return -1;
    }
}

static TlsConn *ConnFromHandle(JNIEnv *env, jlong handle)
{
    TlsConn *conn = (TlsConn *)(uintptr_t)handle;
    if (conn == NULL || conn->ctx == NULL) {
        ThrowByName(env, "java/lang/IllegalStateException", "TLS connection has been released");
        return NULL;
    }
    return conn;
}

static void CheckRet(JNIEnv *env, const char *operation, int32_t ret)
{
    if (ret != HITLS_SUCCESS) {
        ThrowHitlsError(env, NULL, operation, ret, false);
    }
}

/* ---- transport callbacks ---------------------------------------------------------------- */

static int32_t UioWrite(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *writeLen)
{
    TlsConn *conn = (TlsConn *)BSL_UIO_GetUserData(uio);
    *writeLen = 0;
    if (conn == NULL) {
        return BSL_UIO_IO_EXCEPTION;
    }
    if (len == 0) {
        return BSL_SUCCESS;
    }
    bool ok = conn->isDtls ? DatagramAppend(conn, (const uint8_t *)buf, len)
                           : OutQueueAppend(conn, (const uint8_t *)buf, len);
    if (!ok) {
        return BSL_UIO_IO_EXCEPTION;
    }
    *writeLen = len;
    return BSL_SUCCESS;
}

static int32_t UioRead(BSL_UIO *uio, void *buf, uint32_t len, uint32_t *readLen)
{
    TlsConn *conn = (TlsConn *)BSL_UIO_GetUserData(uio);
    *readLen = 0;
    if (conn == NULL) {
        return BSL_UIO_IO_EXCEPTION;
    }
    uint32_t available = conn->inLen - conn->inOff;
    if (available == 0 || len == 0) {
        /* Success with no data means "would block" to the record layer. */
        return BSL_SUCCESS;
    }
    uint32_t n = available < len ? available : len;
    memcpy(buf, conn->in + conn->inOff, n);
    /* A datagram is delivered by a single read; whatever does not fit is dropped. */
    conn->inOff = conn->isDtls ? conn->inLen : conn->inOff + n;
    *readLen = n;
    return BSL_SUCCESS;
}

static int32_t UioCtrl(BSL_UIO *uio, int32_t cmd, int32_t larg, void *parg)
{
    TlsConn *conn = (TlsConn *)BSL_UIO_GetUserData(uio);
    switch (cmd) {
        case BSL_UIO_UDP_GET_MTU_OVERHEAD:
            if (parg == NULL || larg != (int32_t)sizeof(uint8_t)) {
                return BSL_UIO_FAIL;
            }
            *(uint8_t *)parg = DATAGRAM_MTU_OVERHEAD;
            return BSL_SUCCESS;
        case BSL_UIO_UDP_QUERY_MTU:
            if (parg == NULL || larg != (int32_t)sizeof(uint32_t)) {
                return BSL_UIO_FAIL;
            }
            *(uint32_t *)parg = (conn != NULL && conn->mtu != 0) ? conn->mtu : DEFAULT_DATAGRAM_MTU;
            return BSL_SUCCESS;
        case BSL_UIO_UDP_MTU_EXCEEDED:
            if (parg == NULL || larg != (int32_t)sizeof(bool)) {
                return BSL_UIO_FAIL;
            }
            *(bool *)parg = false;
            return BSL_SUCCESS;
        case BSL_UIO_GET_PEER_IP_ADDR: {
            /* Only used as input of the cookie HMAC, so any stable peer identifier will do. */
            if (parg == NULL || larg <= 0) {
                return BSL_UIO_FAIL;
            }
            memset(parg, 0, (size_t)larg);
            if (conn != NULL && conn->peerAddressLen > 0) {
                uint32_t n = conn->peerAddressLen < (uint32_t)larg ? conn->peerAddressLen : (uint32_t)larg;
                memcpy(parg, conn->peerAddress, n);
            }
            return BSL_SUCCESS;
        }
        case BSL_UIO_PENDING:
        case BSL_UIO_WPENDING:
            if (parg == NULL || larg != (int32_t)sizeof(uint64_t)) {
                return BSL_UIO_FAIL;
            }
            *(uint64_t *)parg = 0;
            return BSL_SUCCESS;
        default:
            /* BSL_UIO_FLUSH and everything else: nothing to do for an in-memory transport. */
            return BSL_SUCCESS;
    }
}

static BSL_UIO_Method *NewUioMethod(BSL_UIO_TransportType type)
{
    BSL_UIO_Method *method = BSL_UIO_NewMethod();
    if (method == NULL) {
        return NULL;
    }
    if (BSL_UIO_SetMethodType(method, type) != BSL_SUCCESS ||
        BSL_UIO_SetMethod(method, BSL_UIO_WRITE_CB, UioWrite) != BSL_SUCCESS ||
        BSL_UIO_SetMethod(method, BSL_UIO_READ_CB, UioRead) != BSL_SUCCESS ||
        BSL_UIO_SetMethod(method, BSL_UIO_CTRL_CB, UioCtrl) != BSL_SUCCESS) {
        BSL_UIO_FreeMethod(method);
        return NULL;
    }
    return method;
}

/* ---- protocol callbacks ----------------------------------------------------------------- */

/* DER encoding of a certificate as a Java byte array, or NULL. */
static jbyteArray CertToJava(JNIEnv *env, HITLS_X509_Cert *cert)
{
    uint32_t encodeLen = 0;
    uint8_t *encode = NULL;
    if (cert == NULL ||
        HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODELEN, &encodeLen, sizeof(uint32_t)) != HITLS_PKI_SUCCESS ||
        HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODE, &encode, 0) != HITLS_PKI_SUCCESS ||
        encode == NULL || encodeLen == 0 || encodeLen > INT32_MAX) {
        BSL_ERR_ClearError();
        return NULL;
    }
    jbyteArray der = (*env)->NewByteArray(env, (jsize)encodeLen);
    if (der != NULL) {
        (*env)->SetByteArrayRegion(env, der, 0, (jsize)encodeLen, (const jbyte *)encode);
    }
    return der;
}

static jobjectArray CertListToJava(JNIEnv *env, BslList *list)
{
    if (list == NULL) {
        return NULL;
    }
    int32_t count = BSL_LIST_COUNT(list);
    if (count <= 0) {
        return NULL;
    }
    jobjectArray result = (*env)->NewObjectArray(env, count, g_byteArrayClass, NULL);
    if (result == NULL) {
        return NULL;
    }
    int32_t index = 0;
    for (BslListNode *node = BSL_LIST_FirstNode(list); node != NULL && index < count;
        node = BSL_LIST_GetNextNode(list, node), index++) {
        jbyteArray der = CertToJava(env, (HITLS_X509_Cert *)BSL_LIST_GetData(node));
        if (der == NULL) {
            (*env)->DeleteLocalRef(env, result);
            return NULL;
        }
        (*env)->SetObjectArrayElement(env, result, index, der);
        (*env)->DeleteLocalRef(env, der);
    }
    if (index != count) {
        (*env)->DeleteLocalRef(env, result);
        return NULL;
    }
    return result;
}

static int32_t VerifyCallback(HITLS_CERT_StoreCtx *storeCtx, void *arg)
{
    (void)arg;
    HITLS_Ctx *ctx = NULL;
    HITLS_X509_List *chain = NULL;
    HITLS_X509_StoreCtx *store = (HITLS_X509_StoreCtx *)storeCtx;
    if (HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_USR_DATA, &ctx, sizeof(void *)) != HITLS_PKI_SUCCESS ||
        HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_PEER_CERT_CHAIN, &chain,
            sizeof(HITLS_X509_List *)) != HITLS_PKI_SUCCESS || ctx == NULL) {
        return 0;
    }
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL) {
        return 0;
    }
    JNIEnv *env = conn->env;
    jint verdict = org_openhitls_crypto_core_TlsNative_VERIFY_FAILED;
    jobjectArray derChain = CertListToJava(env, chain);
    if (derChain != NULL) {
        verdict = (*env)->CallIntMethod(env, conn->callbacks, g_verifyMethod, derChain);
        (*env)->DeleteLocalRef(env, derChain);
    }
    if ((*env)->ExceptionCheck(env)) {
        StashException(conn);
        verdict = org_openhitls_crypto_core_TlsNative_VERIFY_FAILED;
    }
    if (verdict == VERIFY_OK) {
        return HITLS_APP_VERIFY_CALLBACK_SUCCESS;
    }
    /* The verify error selects the alert: expired, revoked, unknown_ca, else bad_certificate. */
    int32_t x509Err = 0;
    if (verdict == VERIFY_EXPIRED) {
        x509Err = HITLS_X509_ERR_TIME_EXPIRED;
    } else if (verdict == VERIFY_REVOKED) {
        x509Err = HITLS_X509_ERR_VFY_CERT_REVOKED;
    } else if (verdict == VERIFY_UNKNOWN_CA) {
        x509Err = HITLS_X509_ERR_ROOT_CERT_NOT_FOUND;
    }
    if (x509Err != 0) {
        (void)HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_ERROR, &x509Err, sizeof(int32_t));
    }
    return 0;
}

static bool ClientKeyAllowed(const TlsConn *conn, int32_t type)
{
    switch (type) {
        case TLS_CERT_KEY_TYPE_ECDSA:
        case TLS_CERT_KEY_TYPE_ED25519:
            return !conn->excludeEcdsaSign;
        case TLS_CERT_KEY_TYPE_RSA:
        case TLS_CERT_KEY_TYPE_RSA_PSS:
            return !conn->excludeRsaSign;
        case TLS_CERT_KEY_TYPE_ML_DSA:
            return true;
        default:
            return false;
    }
}

static jintArray ClientSignatureSchemes(const TlsConn *conn)
{
    JNIEnv *env = conn->env;
    int32_t count = HITLS_GetSharedSigAlgs(conn->ctx, -1, NULL, NULL, NULL);
    jintArray result = (*env)->NewIntArray(env, count);
    if (result == NULL || count == 0) {
        return result;
    }
    jint *schemes = (*env)->GetIntArrayElements(env, result, NULL);
    if (schemes == NULL) {
        (*env)->DeleteLocalRef(env, result);
        return NULL;
    }
    for (int32_t i = 0; i < count; i++) {
        uint16_t scheme;
        int32_t type;
        if (HITLS_GetSharedSigAlgs(conn->ctx, i, &scheme, &type, NULL) == 0) {
            break;
        }
        /* Zero is not a signature scheme and is ignored by the Java lookup. */
        schemes[i] = ClientKeyAllowed(conn, type) ? scheme : 0;
    }
    (*env)->ReleaseIntArrayElements(env, result, schemes, 0);
    return result;
}

static int32_t CertCallback(HITLS_Ctx *ctx, void *arg)
{
    (void)arg;
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL) {
        return 0;
    }
    JNIEnv *env = conn->env;
    jintArray schemes = ClientSignatureSchemes(conn);
    if (schemes == NULL) {
        StashException(conn);
        return 0;
    }
    jboolean ok = (*env)->CallBooleanMethod(env, conn->callbacks, g_selectCertMethod, schemes);
    (*env)->DeleteLocalRef(env, schemes);
    if ((*env)->ExceptionCheck(env)) {
        StashException(conn);
        return 0;
    }
    return ok == JNI_TRUE ? 1 : 0;
}

static int32_t AlpnSelectCallback(HITLS_Ctx *ctx, uint8_t **selectedProto, uint8_t *selectedProtoSize,
    uint8_t *clientAlpnList, uint32_t clientAlpnListSize, void *userData)
{
    (void)userData;
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL || clientAlpnList == NULL ||
        clientAlpnListSize == 0 || clientAlpnListSize > UINT16_MAX) {
        return HITLS_ALPN_ERR_NOACK;
    }
    JNIEnv *env = conn->env;
    jbyteArray list = (*env)->NewByteArray(env, (jsize)clientAlpnListSize);
    if (list == NULL) {
        StashException(conn);
        return HITLS_ALPN_ERR_ALERT_FATAL;
    }
    (*env)->SetByteArrayRegion(env, list, 0, (jsize)clientAlpnListSize, (const jbyte *)clientAlpnList);
    jint offset = (*env)->CallIntMethod(env, conn->callbacks, g_selectAlpnMethod, list);
    (*env)->DeleteLocalRef(env, list);
    if ((*env)->ExceptionCheck(env)) {
        StashException(conn);
        return HITLS_ALPN_ERR_ALERT_FATAL;
    }
    if (offset == ALPN_NO_ACK) {
        return HITLS_ALPN_ERR_NOACK;
    }
    if (offset < 0 || (uint32_t)offset >= clientAlpnListSize) {
        return HITLS_ALPN_ERR_ALERT_FATAL;
    }
    uint8_t protoLen = clientAlpnList[offset];
    if (protoLen == 0 || (uint32_t)offset + 1 + protoLen > clientAlpnListSize) {
        return HITLS_ALPN_ERR_ALERT_FATAL;
    }
    /* openHiTLS copies the selection before the ClientHello buffer is released. */
    *selectedProto = clientAlpnList + offset + 1;
    *selectedProtoSize = protoLen;
    return HITLS_ALPN_ERR_OK;
}

/*
 * Returns the host_name entry of the server_name extension of the ClientHello being processed,
 * or NULL if there is none. *failed is set if the Java array could not be created.
 */
static jbyteArray ClientHelloHostName(JNIEnv *env, HITLS_Ctx *ctx, bool *failed)
{
    uint8_t *ext = NULL;
    uint32_t extLen = 0;
    *failed = false;
    if (HITLS_ClientHelloGetExtension(ctx, EXTENSION_SERVER_NAME, &ext, &extLen) != HITLS_SUCCESS || ext == NULL ||
        extLen < 2) {
        return NULL;
    }
    uint32_t listLen = ((uint32_t)ext[0] << 8) | ext[1];
    if (listLen > extLen - 2) {
        return NULL;
    }
    uint32_t off = 2;
    uint32_t end = 2 + listLen;
    while (end - off >= 3) {
        uint8_t type = ext[off];
        uint32_t nameLen = ((uint32_t)ext[off + 1] << 8) | ext[off + 2];
        off += 3;
        if (nameLen > end - off) {
            return NULL;
        }
        if (type == SERVER_NAME_TYPE_HOST) {
            if (nameLen == 0) {
                return NULL;
            }
            jbyteArray name = (*env)->NewByteArray(env, (jsize)nameLen);
            if (name == NULL) {
                *failed = true;
                return NULL;
            }
            (*env)->SetByteArrayRegion(env, name, 0, (jsize)nameLen, (const jbyte *)(ext + off));
            return name;
        }
        off += nameLen;
    }
    return NULL;
}

static uint32_t ReadUint16(const uint8_t *p)
{
    return ((uint32_t)p[0] << 8) | p[1];
}

static jbyteArray CallbackBytes(TlsConn *conn, const uint8_t *data, uint32_t len)
{
    JNIEnv *env = conn->env;
    jbyteArray bytes = (*env)->NewByteArray(env, (jsize)len);
    if (bytes == NULL) {
        StashException(conn);
        return NULL;
    }
    (*env)->SetByteArrayRegion(env, bytes, 0, (jsize)len, (const jbyte *)data);
    return bytes;
}

static void PeerSchemes(TlsConn *conn, const uint8_t *data, uint32_t len)
{
    if (len < 2 || ReadUint16(data) > len - 2 || (ReadUint16(data) & 1u) != 0) {
        return;
    }
    JNIEnv *env = conn->env;
    jbyteArray bytes = CallbackBytes(conn, data + 2, ReadUint16(data));
    if (bytes != NULL) {
        (*env)->CallVoidMethod(env, conn->callbacks, g_peerSchemesMethod, bytes);
        (*env)->DeleteLocalRef(env, bytes);
        StashException(conn);
    }
}

static void CertificateRequestSchemes(TlsConn *conn, bool is13, const uint8_t *body, uint32_t len)
{
    /* certificate_types (1.2) or certificate_request_context (1.3). */
    if (len == 0 || len - 1 < body[0]) {
        return;
    }
    uint32_t pos = 1u + body[0];
    conn->excludeRsaSign = !is13 && memchr(body + 1, CERT_TYPE_RSA_SIGN, body[0]) == NULL;
    conn->excludeEcdsaSign = !is13 && memchr(body + 1, CERT_TYPE_ECDSA_SIGN, body[0]) == NULL;
    if (!is13) {
        PeerSchemes(conn, body + pos, len - pos);
        return;
    }
    if (len - pos < 2 || ReadUint16(body + pos) != len - pos - 2) {
        return;
    }
    pos += 2;
    /* RFC 8446 section 4.2.3: signature_algorithms_cert takes precedence for certificate signatures. */
    const uint8_t *schemes = NULL;
    uint32_t schemesLen = 0;
    while (len - pos >= 4) {
        uint32_t type = ReadUint16(body + pos);
        uint32_t size = ReadUint16(body + pos + 2);
        pos += 4;
        if (size > len - pos) {
            return;
        }
        if (type == EXTENSION_SIGNATURE_ALGORITHMS_CERT ||
            (type == EXTENSION_SIGNATURE_ALGORITHMS && schemes == NULL)) {
            schemes = body + pos;
            schemesLen = size;
        }
        pos += size;
    }
    if (pos == len && schemes != NULL) {
        PeerSchemes(conn, schemes, schemesLen);
    }
}

static bool NotifyTicket(TlsConn *conn, const uint8_t *ticket, uint32_t len, jint lifetime)
{
    JNIEnv *env = conn->env;
    jbyteArray bytes = CallbackBytes(conn, ticket, len);
    if (bytes == NULL) {
        return false;
    }
    jboolean accepted = (*env)->CallBooleanMethod(env, conn->callbacks, g_ticketMethod, bytes, lifetime);
    (*env)->DeleteLocalRef(env, bytes);
    if ((*env)->ExceptionCheck(env)) {
        StashException(conn);
        return false;
    }
    return accepted == JNI_TRUE;
}

/* Decline this identity without aborting the handshake. */
static int32_t DeclineTicket(uint8_t *name, uint32_t size, HITLS_CipherParameters *cipher, uint8_t encrypt)
{
    (void)name;
    (void)size;
    (void)cipher;
    (void)encrypt;
    return HITLS_TICKET_KEY_RET_FAIL;
}

static int32_t OfferedTicket(HITLS_Ctx *ctx, const uint8_t *id, uint32_t len, HITLS_Session **session)
{
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    *session = NULL;
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL || id == NULL || len > UINT16_MAX) {
        return HITLS_PSK_FIND_SESSION_CB_FAIL;
    }
    /* openHiTLS tries the encrypted ticket after this callback returns no external PSK. */
    bool live = NotifyTicket(conn, id, len, -1);
    int32_t ret = HITLS_CFG_SetTicketKeyCallback(HITLS_GetGlobalConfig(ctx), live ? NULL : DeclineTicket);
    return ret == HITLS_SUCCESS ? HITLS_PSK_FIND_SESSION_CB_SUCCESS : HITLS_PSK_FIND_SESSION_CB_FAIL;
}

static void MessageCallback(int32_t sending, int32_t version, int32_t type, const void *msg, uint32_t len,
    HITLS_Ctx *ctx, void *arg)
{
    (void)arg;
    if (type != REC_HANDSHAKE || msg == NULL) {
        return;
    }
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL) {
        return;
    }
    uint32_t header = conn->isDtls ? DTLS_HANDSHAKE_HEADER_LEN : TLS_HANDSHAKE_HEADER_LEN;
    if (len <= header) {
        return;
    }
    const uint8_t *data = (const uint8_t *)msg;
    const uint8_t *body = data + header;
    len -= header;
    bool is13 = version == HITLS_VERSION_TLS13 || version == HITLS_VERSION_DTLS13;
    if (conn->isClient && !sending && data[0] == HS_CERTIFICATE_REQUEST) {
        /* In TLCP the certificate types are followed by the CA names, there is no list of schemes. */
        if (!conn->isTlcp) {
            CertificateRequestSchemes(conn, is13, body, len);
        }
    } else if (!conn->isClient && sending && data[0] == HS_SERVER_HELLO && is13) {
        /* Ticket selection is over. A full handshake must be able to issue new tickets. */
        (void)HITLS_CFG_SetTicketKeyCallback(HITLS_GetGlobalConfig(ctx), NULL);
    } else if (!conn->isClient && sending && data[0] == HS_NEW_SESSION_TICKET && is13 && len >= 9) {
        /* RFC 8446 section 4.6.1: lifetime, age_add, opaque nonce, opaque ticket. */
        uint32_t pos = 9u + body[8];
        if (pos + 2 <= len && ReadUint16(body + pos) <= len - pos - 2) {
            uint32_t lifetime = (ReadUint16(body) << 16) | ReadUint16(body + 2);
            NotifyTicket(conn, body + pos + 2, ReadUint16(body + pos), (jint)lifetime);
        }
    }
}

/*
 * Servers: runs before the stack looks at the ClientHello. TLS 1.3 is only negotiated if a
 * certificate is already installed at that point, so this is where Java decides about the
 * requested server name and hands over the certificates to use.
 */
static int32_t ClientHelloCallback(HITLS_Ctx *ctx, int32_t *alert, void *arg)
{
    (void)arg;
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL) {
        return HITLS_CLIENT_HELLO_SUCCESS;
    }
    JNIEnv *env = conn->env;
    if (alert != NULL) {
        *alert = ALERT_INTERNAL_ERROR_VALUE;
    }
    uint8_t *schemes = NULL;
    uint32_t schemesLen = 0;
    /* A TLCP server ignores these extensions. */
    if (!conn->isTlcp &&
        HITLS_ClientHelloGetExtension(ctx, EXTENSION_SIGNATURE_ALGORITHMS_CERT, &schemes, &schemesLen) ==
        HITLS_CALLBACK_CLIENT_HELLO_EXTENSION_NOT_FOUND) {
        (void)HITLS_ClientHelloGetExtension(ctx, EXTENSION_SIGNATURE_ALGORITHMS, &schemes, &schemesLen);
    }
    if (schemes != NULL) {
        PeerSchemes(conn, schemes, schemesLen);
    }
    conn->sniDecision = SNI_NO_ACK;
    bool failed = false;
    jbyteArray hostName = ClientHelloHostName(env, ctx, &failed);
    if (failed) {
        StashException(conn);
        return HITLS_CLIENT_HELLO_FAILED;
    }
    if (hostName != NULL) {
        jint decision = (*env)->CallIntMethod(env, conn->callbacks, g_serverNameMethod, hostName);
        (*env)->DeleteLocalRef(env, hostName);
        if ((*env)->ExceptionCheck(env)) {
            StashException(conn);
            return HITLS_CLIENT_HELLO_FAILED;
        }
        if (decision != SNI_ACCEPT && decision != SNI_NO_ACK) {
            if (alert != NULL) {
                *alert = ALERT_UNRECOGNIZED_NAME;
            }
            return HITLS_CLIENT_HELLO_FAILED;
        }
        conn->sniDecision = decision;
    }
    jboolean ok = (*env)->CallBooleanMethod(env, conn->callbacks, g_selectCertMethod, NULL);
    if ((*env)->ExceptionCheck(env)) {
        StashException(conn);
        return HITLS_CLIENT_HELLO_FAILED;
    }
    if (ok != JNI_TRUE) {
        /* No certificate to authenticate with. */
        if (alert != NULL) {
            *alert = ALERT_HANDSHAKE_FAILURE_VALUE;
        }
        return HITLS_CLIENT_HELLO_FAILED;
    }
    return HITLS_CLIENT_HELLO_SUCCESS;
}

/* Tells the stack what ClientHelloCallback decided; a rejected name never gets this far. */
static int32_t ServerNameCallback(HITLS_Ctx *ctx, int *alert, void *arg)
{
    (void)alert;
    (void)arg;
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn != NULL && conn->sniDecision == SNI_ACCEPT) {
        return HITLS_ACCEPT_SNI_ERR_OK;
    }
    return HITLS_ACCEPT_SNI_ERR_NOACK;
}

static HITLS_Session *FindSessionCallback(HITLS_Ctx *ctx, const uint8_t *id, int32_t len, int32_t *copy)
{
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL || id == NULL ||
        len <= 0 || len > (int32_t)HITLS_SESSION_ID_MAX_SIZE) {
        return NULL;
    }
    JNIEnv *env = conn->env;
    jbyteArray bytes = CallbackBytes(conn, id, (uint32_t)len);
    if (bytes == NULL) {
        return NULL;
    }
    jlong handle = (*env)->CallLongMethod(env, conn->callbacks, g_findSessionMethod, bytes);
    (*env)->DeleteLocalRef(env, bytes);
    if ((*env)->ExceptionCheck(env)) {
        StashException(conn);
        return NULL;
    }
    *copy = 0;
    return (HITLS_Session *)(uintptr_t)handle;
}

static int32_t NewSessionCallback(HITLS_Ctx *ctx, HITLS_Session *session)
{
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL || conn->env == NULL || conn->callbacks == NULL || session == NULL) {
        return 0;
    }
    /* Java checks the current timeout before each server ID lookup. A second, fixed
     * deadline here would prevent extending a live session. */
    if (!conn->isClient && HITLS_SESS_SetTimeout(session, UINT32_MAX) != HITLS_SUCCESS) {
        return 0;
    }
    JNIEnv *env = conn->env;
    jboolean taken = (*env)->CallBooleanMethod(env, conn->callbacks, g_newSessionMethod,
        (jlong)(uintptr_t)session);
    if ((*env)->ExceptionCheck(env)) {
        /* newSession() in Java already handles RuntimeException; what reaches this point is an
         * Error such as OutOfMemoryError. It is stashed here and rethrown once the native call
         * returns, so it must not be swallowed silently. */
        StashException(conn);
        return 0;
    }
    return taken == JNI_TRUE ? 1 : 0;
}

static void InfoCallback(const HITLS_Ctx *ctx, int32_t eventType, int32_t value)
{
    if (((uint32_t)eventType & INDICATE_EVENT_ALERT) == 0) {
        return;
    }
    TlsConn *conn = (TlsConn *)HITLS_GetUserData(ctx);
    if (conn == NULL) {
        return;
    }
    int32_t description = (int32_t)((uint32_t)value & 0xff);
    uint32_t level = ((uint32_t)value >> 8) & 0xff;
    if (((uint32_t)eventType & INDICATE_EVENT_READ) != 0) {
        conn->alertReceived = description;
        if (level == ALERT_LEVEL_FATAL_VALUE) {
            conn->fatalAlertReceived = true;
        }
    } else if (((uint32_t)eventType & INDICATE_EVENT_WRITE) != 0) {
        conn->alertSent = description;
    }
}

/* ---- library ---------------------------------------------------------------------------- */

static jclass FindGlobalClass(JNIEnv *env, const char *name)
{
    jclass local = (*env)->FindClass(env, name);
    if (local == NULL) {
        return NULL;
    }
    jclass global = (jclass)(*env)->NewGlobalRef(env, local);
    (*env)->DeleteLocalRef(env, local);
    return global;
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_initIDs(JNIEnv *env, jclass cls)
{
    (void)cls;
    if (g_streamMethod != NULL) {
        return;
    }
    g_sslExceptionClass = FindGlobalClass(env, "javax/net/ssl/SSLException");
    g_sslHandshakeExceptionClass = FindGlobalClass(env, "javax/net/ssl/SSLHandshakeException");
    g_byteArrayClass = FindGlobalClass(env, "[B");
    jclass callbacks = (*env)->FindClass(env, "org/openhitls/crypto/core/TlsNative$Callbacks");
    if (g_sslExceptionClass == NULL || g_sslHandshakeExceptionClass == NULL || g_byteArrayClass == NULL ||
        callbacks == NULL) {
        return;
    }
    g_verifyMethod = (*env)->GetMethodID(env, callbacks, "verifyCertificateChain", "([[B)I");
    g_selectCertMethod = (*env)->GetMethodID(env, callbacks, "selectCertificate", "([I)Z");
    g_selectAlpnMethod = (*env)->GetMethodID(env, callbacks, "selectApplicationProtocol", "([B)I");
    g_serverNameMethod = (*env)->GetMethodID(env, callbacks, "serverNameRequested", "([B)I");
    g_peerSchemesMethod = (*env)->GetMethodID(env, callbacks, "peerSignatureSchemes", "([B)V");
    g_ticketMethod = (*env)->GetMethodID(env, callbacks, "sessionTicket", "([BI)Z");
    g_findSessionMethod = (*env)->GetMethodID(env, callbacks, "findSession", "([B)J");
    g_newSessionMethod = (*env)->GetMethodID(env, callbacks, "newSession", "(J)Z");
    (*env)->DeleteLocalRef(env, callbacks);
    if (g_verifyMethod == NULL || g_selectCertMethod == NULL || g_selectAlpnMethod == NULL ||
        g_serverNameMethod == NULL || g_findSessionMethod == NULL || g_newSessionMethod == NULL ||
        g_peerSchemesMethod == NULL || g_ticketMethod == NULL) {
        return;
    }

    /*
     * The TLS stack creates its algorithm contexts through the default provider of the global
     * library context and draws random numbers from that context's DRBG. JNI_OnLoad has already
     * set up BSL and the legacy global DRBG, so only the provider side is added here.
     */
    int32_t ret = CRYPT_EAL_Init(CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_LOCK | CRYPT_EAL_INIT_PROVIDER |
        CRYPT_EAL_INIT_PROVIDER_RAND);
    if (ret != 0) {
        ThrowHitlsError(env, NULL, "CRYPT_EAL_Init", ret, false);
        return;
    }
    ret = HITLS_CertMethodInit();
    if (ret != HITLS_SUCCESS) {
        ThrowHitlsError(env, NULL, "HITLS_CertMethodInit", ret, false);
        return;
    }
    HITLS_CryptMethodInit();

    BSL_UIO_Method *datagramMethod = NewUioMethod(BSL_UIO_UDP);
    BSL_UIO_Method *streamMethod = NewUioMethod(BSL_UIO_TCP);
    if (datagramMethod == NULL || streamMethod == NULL) {
        BSL_UIO_FreeMethod(datagramMethod);
        BSL_UIO_FreeMethod(streamMethod);
        ThrowOutOfMemory(env);
        return;
    }
    g_datagramMethod = datagramMethod;
    g_streamMethod = streamMethod;
}

JNIEXPORT jstring JNICALL Java_org_openhitls_crypto_core_TlsNative_cipherSuiteName(JNIEnv *env, jclass cls,
    jint cipherSuite)
{
    (void)cls;
    if (cipherSuite < 0 || cipherSuite > UINT16_MAX) {
        return NULL;
    }
    const HITLS_Cipher *cipher = HITLS_CFG_GetCipherByID((uint16_t)cipherSuite);
    if (cipher == NULL) {
        BSL_ERR_ClearError();
        return NULL;
    }
    const uint8_t *name = HITLS_CFG_GetCipherSuiteStdName(cipher);
    if (name == NULL) {
        BSL_ERR_ClearError();
        return NULL;
    }
    return (*env)->NewStringUTF(env, (const char *)name);
}

/* ---- config ----------------------------------------------------------------------------- */

static HITLS_Config *NewConfig(JNIEnv *env, bool dtls, bool tlcp, bool server)
{
    static const uint8_t sessionIdCtx[] = "hitls4j";
    if (g_streamMethod == NULL) {
        ThrowByName(env, "java/lang/IllegalStateException", "TLS native layer is not initialized");
        return NULL;
    }
    HITLS_Config *config;
    if (tlcp) {
        config = dtls ? HITLS_CFG_NewDTLCPConfig() : HITLS_CFG_NewTLCPConfig();
    } else {
        config = dtls ? HITLS_CFG_NewDTLSConfig() : HITLS_CFG_NewTLSConfig();
    }
    if (config == NULL) {
        ThrowHitlsError(env, NULL, "HITLS_CFG_NewConfig", BSL_ERR_PeekLastError(), false);
        return NULL;
    }
    uint32_t cacheMode = (server ? HITLS_SESS_CACHE_SERVER : HITLS_SESS_CACHE_CLIENT) |
        HITLS_SESS_DISABLE_INTERNAL_STORE | HITLS_SESS_DISABLE_INTERNAL_LOOKUP;
    int32_t ret = HITLS_CFG_SetSessionCacheMode(config, cacheMode);
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_SetCertVerifyCb(config, VerifyCallback, NULL);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_SetNewSessionCb(config, NewSessionCallback);
    }
    if (ret == HITLS_SUCCESS && server) {
        ret = HITLS_CFG_SetSessionGetCb(config, FindSessionCallback);
    }
    if (ret == HITLS_SUCCESS && server && !tlcp) {
        ret = HITLS_CFG_SetPskFindSessionCallback(config, OfferedTicket);
    }
    if (ret == HITLS_SUCCESS && !server) {
        /* A client picks its certificate when the server asks for one. */
        ret = HITLS_CFG_SetCertCb(config, CertCallback, NULL);
    }
    if (ret == HITLS_SUCCESS && server) {
        /* Use IDs for (D)TLS 1.2 and (D)TLCP. openHiTLS controls 1.3 tickets separately. */
        ret = HITLS_CFG_SetSessionTicketSupport(config, false);
        if (ret == HITLS_SUCCESS) {
            ret = HITLS_CFG_SetClientHelloCb(config, ClientHelloCallback, NULL);
        }
        if (ret == HITLS_SUCCESS) {
            ret = HITLS_CFG_SetAlpnProtosSelectCb(config, AlpnSelectCallback, NULL);
        }
        if (ret == HITLS_SUCCESS) {
            ret = HITLS_CFG_SetServerNameCb(config, ServerNameCallback);
        }
        if (ret == HITLS_SUCCESS) {
            ret = HITLS_CFG_SetSessionIdCtx(config, sessionIdCtx, (uint32_t)(sizeof(sessionIdCtx) - 1));
        }
        if (ret == HITLS_SUCCESS && dtls) {
            /* Make a DTLS or DTLCP server prove the client address with a cookie before it commits state. */
            ret = HITLS_CFG_SetDtlsCookieExchangeSupport(config, true);
        }
    }
    if (ret != HITLS_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        ThrowHitlsError(env, NULL, "HITLS_CFG setup", ret, false);
        return NULL;
    }
    return config;
}

JNIEXPORT jlong JNICALL Java_org_openhitls_crypto_core_TlsNative_configNew(JNIEnv *env, jclass cls,
    jboolean dtls, jboolean tlcp, jboolean server)
{
    (void)cls;
    return (jlong)(uintptr_t)NewConfig(env, dtls, tlcp, server);
}

/* Ticket callbacks belong to the configuration. Keep a server's selection local to
 * one connection while sharing the SSLContext's native ticket key and lifetime. */
static HITLS_Ctx *NewServerConnection(JNIEnv *env, HITLS_Config *shared, bool dtls)
{
    HITLS_Config *config = NewConfig(env, dtls, false, true);
    if (config == NULL) {
        return NULL;
    }
    /* HITLS_CFG_GetSessionTicketKey: 16-byte name and two 32-byte keys. */
    uint8_t key[16 + 32 + 32];
    uint32_t len = 0;
    uint64_t timeout = 0;
    int32_t ret = HITLS_CFG_GetSessionTicketKey(shared, key, sizeof(key), &len);
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_SetSessionTicketKey(config, key, len);
    }
    BSL_SAL_CleanseData(key, sizeof(key));
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_GetSessionTimeout(shared, &timeout);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_SetSessionTimeout(config, timeout);
    }
    HITLS_Ctx *ctx = ret == HITLS_SUCCESS ? HITLS_New(config) : NULL;
    HITLS_CFG_FreeConfig(config);
    if (ret != HITLS_SUCCESS) {
        CheckRet(env, "server ticket configuration", ret);
    }
    return ctx;
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_configFree(JNIEnv *env, jclass cls, jlong config)
{
    (void)env;
    (void)cls;
    if (config != 0) {
        HITLS_CFG_FreeConfig((HITLS_Config *)(uintptr_t)config);
    }
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_configSetSessionTimeout(JNIEnv *env, jclass cls,
    jlong config, jlong seconds)
{
    (void)cls;
    if (config == 0 || seconds < 0) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "invalid session timeout");
        return;
    }
    CheckRet(env, "HITLS_CFG_SetSessionTimeout",
        HITLS_CFG_SetSessionTimeout((HITLS_Config *)(uintptr_t)config, (uint64_t)seconds));
}

/* ---- connection setup ------------------------------------------------------------------- */

static void ConnDestroy(JNIEnv *env, TlsConn *conn)
{
    if (conn == NULL) {
        return;
    }
    if (conn->ctx != NULL) {
        (void)HITLS_SetUserData(conn->ctx, NULL);
        HITLS_Free(conn->ctx);
        conn->ctx = NULL;
    }
    if (conn->uio != NULL) {
        (void)BSL_UIO_SetUserData(conn->uio, NULL);
        BSL_UIO_Free(conn->uio);
        conn->uio = NULL;
    }
    if (conn->pendingException != NULL) {
        (*env)->DeleteGlobalRef(env, conn->pendingException);
        conn->pendingException = NULL;
    }
    while (conn->dgramHead != NULL) {
        DatagramPop(conn);
    }
    free(conn->helloVerify);
    DatagramListFree(conn->lastFlight);
    free(conn->out);
    free(conn->inScratch);
    if (conn->plainScratch != NULL) {
        BSL_SAL_CleanseData(conn->plainScratch, conn->plainScratchCap);
        free(conn->plainScratch);
    }
    free(conn);
}

JNIEXPORT jlong JNICALL Java_org_openhitls_crypto_core_TlsNative_connNew(JNIEnv *env, jclass cls, jlong configHandle,
    jboolean client, jboolean dtls, jboolean tlcp, jboolean enable13)
{
    (void)cls;
    HITLS_Config *config = (HITLS_Config *)(uintptr_t)configHandle;
    if (config == NULL || g_streamMethod == NULL) {
        ThrowByName(env, "java/lang/IllegalStateException", "TLS config has been released");
        return 0;
    }
    TlsConn *conn = (TlsConn *)calloc(1, sizeof(TlsConn));
    if (conn == NULL) {
        ThrowOutOfMemory(env);
        return 0;
    }
    conn->isClient = (client == JNI_TRUE);
    conn->isDtls = (dtls == JNI_TRUE);
    conn->isTlcp = (tlcp == JNI_TRUE);
    conn->alertSent = ALERT_NONE;
    conn->alertReceived = ALERT_NONE;

    conn->ctx = (!conn->isClient && !conn->isTlcp && enable13) ? NewServerConnection(env, config, conn->isDtls)
        : HITLS_New(config);
    if (conn->ctx == NULL) {
        int32_t err = BSL_ERR_PeekLastError();
        ConnDestroy(env, conn);
        if (!(*env)->ExceptionCheck(env)) {
            ThrowHitlsError(env, NULL, "HITLS_New", err, false);
        }
        return 0;
    }

    conn->uio = BSL_UIO_New(conn->isDtls ? g_datagramMethod : g_streamMethod);
    if (conn->uio == NULL) {
        ConnDestroy(env, conn);
        ThrowOutOfMemory(env);
        return 0;
    }
    BSL_UIO_SetInit(conn->uio, true);
    int32_t ret = BSL_UIO_SetUserData(conn->uio, conn);
    if (ret == BSL_SUCCESS) {
        ret = HITLS_SetUserData(conn->ctx, conn);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SetUio(conn->ctx, conn->uio);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SetEndPoint(conn->ctx, conn->isClient);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SetInfoCb(conn->ctx, InfoCallback);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SetMsgCb(conn->ctx, MessageCallback);
    }
    if (ret == HITLS_SUCCESS && !conn->isClient) {
        /* Without this a server silently skips every DHE cipher suite for lack of DH parameters. */
        ret = HITLS_SetDhAutoSupport(conn->ctx, true);
    }
    if (ret != HITLS_SUCCESS) {
        ConnDestroy(env, conn);
        ThrowHitlsError(env, NULL, "HITLS connection setup", ret, false);
        return 0;
    }
    return (jlong)(uintptr_t)conn;
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connFree(JNIEnv *env, jclass cls, jlong handle)
{
    (void)cls;
    ConnDestroy(env, (TlsConn *)(uintptr_t)handle);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetVersions(JNIEnv *env, jclass cls, jlong handle,
    jint minVersion, jint maxVersion)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    CheckRet(env, "HITLS_SetVersion", HITLS_SetVersion(conn->ctx, (uint32_t)minVersion, (uint32_t)maxVersion));
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetCipherSuites(JNIEnv *env, jclass cls,
    jlong handle, jintArray cipherSuites, jboolean clearTls13)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    jsize count = cipherSuites == NULL ? 0 : (*env)->GetArrayLength(env, cipherSuites);
    if (count <= 0 || count > MAX_CIPHER_SUITES) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "invalid cipher suite list");
        return;
    }
    jint ids[MAX_CIPHER_SUITES];
    uint16_t suites[MAX_CIPHER_SUITES];
    (*env)->GetIntArrayRegion(env, cipherSuites, 0, count, ids);
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    for (jsize i = 0; i < count; i++) {
        suites[i] = (uint16_t)ids[i];
    }
    int32_t ret = HITLS_SetCipherSuites(conn->ctx, suites, (uint32_t)count);
    if (ret == HITLS_SUCCESS && clearTls13) {
        ret = HITLS_ClearTLS13CipherSuites(conn->ctx);
    }
    CheckRet(env, "HITLS_SetCipherSuites", ret);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetClientAuth(JNIEnv *env, jclass cls,
    jlong handle, jint mode)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    /*
     * A session is only resumed under the session id context it was created under. Connections
     * that insist on a client certificate get a context of their own, so that a session set up
     * without one can never be resumed on them.
     */
    static const uint8_t requiredCtx[] = "hitls4j/client-auth";
    static const uint8_t defaultCtx[] = "hitls4j";
    int32_t ret = HITLS_SetClientVerifySupport(conn->ctx, mode != CLIENT_AUTH_NONE);
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SetNoClientCertSupport(conn->ctx, mode != CLIENT_AUTH_REQUIRED);
    }
    if (ret == HITLS_SUCCESS) {
        ret = mode == CLIENT_AUTH_REQUIRED
            ? HITLS_SetSessionIdCtx(conn->ctx, requiredCtx, (uint32_t)(sizeof(requiredCtx) - 1))
            : HITLS_SetSessionIdCtx(conn->ctx, defaultCtx, (uint32_t)(sizeof(defaultCtx) - 1));
    }
    CheckRet(env, "HITLS_SetClientVerifySupport", ret);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetCipherServerPreference(JNIEnv *env,
    jclass cls, jlong handle, jboolean enabled)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    CheckRet(env, "HITLS_SetCipherServerPreference",
        HITLS_SetCipherServerPreference(conn->ctx, enabled == JNI_TRUE));
}

/* Copies a Java byte array into a malloc'ed buffer. Returns NULL with an exception pending on failure. */
static uint8_t *CopyByteArray(JNIEnv *env, jbyteArray array, uint32_t *len)
{
    *len = 0;
    if (array == NULL) {
        ThrowByName(env, "java/lang/NullPointerException", "byte array is null");
        return NULL;
    }
    jsize arrayLen = (*env)->GetArrayLength(env, array);
    uint8_t *buf = (uint8_t *)malloc(arrayLen > 0 ? (size_t)arrayLen : 1);
    if (buf == NULL) {
        ThrowOutOfMemory(env);
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, array, 0, arrayLen, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
        free(buf);
        return NULL;
    }
    *len = (uint32_t)arrayLen;
    return buf;
}

JNIEXPORT jboolean JNICALL Java_org_openhitls_crypto_core_TlsNative_namedGroupAvailable(JNIEnv *env, jclass cls,
    jbyteArray name)
{
    (void)cls;
    uint32_t len = 0;
    uint8_t *group = CopyByteArray(env, name, &len);
    if (group == NULL) {
        return JNI_FALSE;
    }
    /* The group names are those of the providers a config loads, so a config answers the question. */
    bool available = false;
    HITLS_Config *config = len == 0 ? NULL : HITLS_CFG_NewTLSConfig();
    if (config != NULL) {
        available = HITLS_CFG_SetGroupList(config, (const char *)group, len) == HITLS_SUCCESS;
        HITLS_CFG_FreeConfig(config);
    }
    free(group);
    BSL_ERR_ClearError();
    return available ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetNamedGroups(JNIEnv *env, jclass cls,
    jlong handle, jbyteArray groupList)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    uint32_t len = 0;
    uint8_t *groups = CopyByteArray(env, groupList, &len);
    if (groups == NULL) {
        return;
    }
    int32_t ret = len == 0 ? HITLS_NULL_INPUT : HITLS_SetGroupList(conn->ctx, (const char *)groups, len);
    free(groups);
    CheckRet(env, "HITLS_SetGroupList", ret);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetSignatureSchemes(JNIEnv *env, jclass cls,
    jlong handle, jobjectArray schemes)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    jsize count = schemes == NULL ? 0 : (*env)->GetArrayLength(env, schemes);
    if (count <= 0 || count > MAX_SIGNATURE_SCHEMES) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "invalid signature scheme list");
        return;
    }
    const HITLS_Config *config = HITLS_GetConfig(conn->ctx);
    uint16_t ids[MAX_SIGNATURE_SCHEMES];
    uint16_t used = 0;
    for (jsize i = 0; i < count; i++) {
        jstring scheme = (jstring)(*env)->GetObjectArrayElement(env, schemes, i);
        if (scheme == NULL) {
            ThrowByName(env, "java/lang/IllegalArgumentException", "null signature scheme");
            return;
        }
        const char *name = (*env)->GetStringUTFChars(env, scheme, NULL);
        if (name == NULL) {
            (*env)->DeleteLocalRef(env, scheme);
            return;
        }
        int32_t ret = HITLS_CFG_GetSignatureSchemeId(config, name, &ids[used]);
        (*env)->ReleaseStringUTFChars(env, scheme, name);
        (*env)->DeleteLocalRef(env, scheme);
        if (ret == HITLS_SUCCESS) {
            used++;
        } else if (ret == HITLS_CONFIG_UNSUPPORT_SIGNATURE_ALGORITHM) {
            BSL_ERR_ClearError();
        } else {
            CheckRet(env, "HITLS_CFG_GetSignatureSchemeId", ret);
            return;
        }
    }
    if (used == 0) {
        ThrowSsl(env, true, "No supported signature scheme permitted by AlgorithmConstraints");
        return;
    }
    CheckRet(env, "HITLS_SetSigalgsList", HITLS_SetSigalgsList(conn->ctx, ids, used));
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetServerName(JNIEnv *env, jclass cls,
    jlong handle, jbyteArray hostName)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    uint32_t len = 0;
    uint8_t *name = CopyByteArray(env, hostName, &len);
    if (name == NULL) {
        return;
    }
    int32_t ret = len == 0 ? HITLS_NULL_INPUT : HITLS_SetServerName(conn->ctx, name, len);
    free(name);
    CheckRet(env, "HITLS_SetServerName", ret);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetAlpnProtocols(JNIEnv *env, jclass cls,
    jlong handle, jbyteArray protocols)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    uint32_t len = 0;
    uint8_t *protos = CopyByteArray(env, protocols, &len);
    if (protos == NULL) {
        return;
    }
    int32_t ret = len == 0 ? HITLS_NULL_INPUT : HITLS_SetAlpnProtos(conn->ctx, protos, len);
    free(protos);
    CheckRet(env, "HITLS_SetAlpnProtos", ret);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetSession(JNIEnv *env, jclass cls, jlong handle,
    jlong session)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    /* A null session withdraws an earlier offer. */
    CheckRet(env, "HITLS_SetSession", HITLS_SetSession(conn->ctx, (HITLS_Session *)(uintptr_t)session));
}

JNIEXPORT jbyteArray JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetServerName(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return NULL;
    }
    const char *name = HITLS_GetServerName(conn->ctx, HITLS_SNI_HOSTNAME_TYPE);
    if (name == NULL) {
        return NULL;
    }
    jsize len = (jsize)strlen(name);
    jbyteArray result = (*env)->NewByteArray(env, len);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, len, (const jbyte *)name);
    }
    return result;
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetMaxSendFragment(JNIEnv *env, jclass cls,
    jlong handle, jint length)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    if (length <= 0 || length > UINT16_MAX) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "invalid TLS fragment size");
        return;
    }
    CheckRet(env, "HITLS_SetMaxSendFragment", HITLS_SetMaxSendFragment(conn->ctx, (uint16_t)length));
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetMtu(JNIEnv *env, jclass cls, jlong handle,
    jint mtu)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    if (!conn->isDtls) {
        return;
    }
    if (mtu <= 0 || mtu > UINT16_MAX) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "invalid DTLS packet size");
        return;
    }
    int32_t ret = HITLS_SetMtu(conn->ctx, (uint16_t)mtu);
    if (ret == HITLS_SUCCESS) {
        conn->mtu = (uint32_t)mtu;
    }
    CheckRet(env, "HITLS_SetMtu", ret);
}

/* A zero timeout also prevents the stack from retrying during a handshake read. */
static uint32_t NoDtlsTimeout(HITLS_Ctx *ctx, uint32_t us)
{
    (void)ctx;
    (void)us;
    return 0;
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connDisableRetransmissions(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL || !conn->isDtls) {
        return;
    }
    int32_t ret = HITLS_SetDtlsTimerCb(conn->ctx, NoDtlsTimeout);
    CheckRet(env, "HITLS_SetDtlsTimerCb", ret);
    conn->retransmissionsDisabled = (ret == HITLS_SUCCESS);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetPeerAddress(JNIEnv *env, jclass cls,
    jlong handle, jbyteArray address)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    jsize len = address == NULL ? 0 : (*env)->GetArrayLength(env, address);
    if (len > MAX_PEER_ADDRESS_LEN) {
        len = MAX_PEER_ADDRESS_LEN;
    }
    conn->peerAddressLen = 0;
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, address, 0, len, (jbyte *)conn->peerAddress);
        if ((*env)->ExceptionCheck(env)) {
            return;
        }
        conn->peerAddressLen = (uint32_t)len;
    }
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetCertificate(JNIEnv *env, jclass cls,
    jlong handle, jobjectArray derChain, jbyteArray pkcs8Key)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    jsize count = derChain == NULL ? 0 : (*env)->GetArrayLength(env, derChain);
    if (count <= 0 || pkcs8Key == NULL) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "certificate chain and private key are required");
        return;
    }
    /* Per-connection settings live in the connection's own copy of the configuration. */
    HITLS_Config *config = (HITLS_Config *)(uintptr_t)HITLS_GetConfig(conn->ctx);
    for (jsize i = 0; i < count; i++) {
        jbyteArray der = (jbyteArray)(*env)->GetObjectArrayElement(env, derChain, i);
        uint32_t len = 0;
        uint8_t *buf = CopyByteArray(env, der, &len);
        if (der != NULL) {
            (*env)->DeleteLocalRef(env, der);
        }
        if (buf == NULL) {
            return;
        }
        int32_t ret;
        if (i == 0) {
            /* The leaf becomes the current certificate; the chain and the key attach to it. */
            ret = HITLS_CFG_LoadCertBuffer(config, buf, len, TLS_PARSE_FORMAT_ASN1);
        } else {
            HITLS_CERT_X509 *cert = HITLS_CFG_ParseCert(config, buf, len, TLS_PARSE_TYPE_BUFF, TLS_PARSE_FORMAT_ASN1);
            if (cert == NULL) {
                ret = HITLS_CFG_ERR_LOAD_CERT_BUFFER;
            } else {
                ret = HITLS_CFG_AddChainCert(config, cert, false);
                if (ret != HITLS_SUCCESS) {
                    (void)HITLS_CFG_FreeCert(config, cert);
                }
            }
        }
        free(buf);
        if (ret != HITLS_SUCCESS) {
            ThrowHitlsError(env, NULL, i == 0 ? "loading certificate" : "loading chain certificate", ret, false);
            return;
        }
    }
    uint32_t keyLen = 0;
    uint8_t *key = CopyByteArray(env, pkcs8Key, &keyLen);
    if (key == NULL) {
        return;
    }
    int32_t ret = keyLen == 0 ? HITLS_NULL_INPUT : HITLS_CFG_LoadKeyBuffer(config, key, keyLen, TLS_PARSE_FORMAT_ASN1);
    BSL_SAL_CleanseData(key, keyLen);
    free(key);
    if (ret != HITLS_SUCCESS) {
        ThrowHitlsError(env, NULL, "loading private key", ret, false);
    }
}

/* Parses a DER certificate. Returns NULL with an exception pending on failure. */
static HITLS_CERT_X509 *ParseCert(JNIEnv *env, HITLS_Config *config, jbyteArray der, const char *operation)
{
    uint32_t len = 0;
    uint8_t *buf = CopyByteArray(env, der, &len);
    if (buf == NULL) {
        return NULL;
    }
    HITLS_CERT_X509 *cert = HITLS_CFG_ParseCert(config, buf, len, TLS_PARSE_TYPE_BUFF, TLS_PARSE_FORMAT_ASN1);
    free(buf);
    if (cert == NULL) {
        ThrowHitlsError(env, NULL, operation, HITLS_CFG_ERR_LOAD_CERT_BUFFER, false);
    }
    return cert;
}

/*
 * Installs the signing or the encryption certificate of a TLCP pair with its private key. The
 * configuration owns whatever it took. Returns false with an exception pending on failure.
 */
static bool SetTlcpCertificate(JNIEnv *env, HITLS_Config *config, jbyteArray der, jbyteArray pkcs8Key,
    bool encryption)
{
    const char *operation = encryption ? "loading encryption certificate" : "loading signing certificate";
    HITLS_CERT_X509 *cert = ParseCert(env, config, der, operation);
    if (cert == NULL) {
        return false;
    }
    int32_t ret = HITLS_CFG_SetTlcpCertificate(config, cert, false, encryption);
    if (ret != HITLS_SUCCESS) {
        (void)HITLS_CFG_FreeCert(config, cert);
        ThrowHitlsError(env, NULL, operation, ret, false);
        return false;
    }
    uint32_t len = 0;
    uint8_t *encoded = CopyByteArray(env, pkcs8Key, &len);
    if (encoded == NULL) {
        return false;
    }
    HITLS_CERT_Key *key = HITLS_CFG_ParseKey(config, encoded, len, TLS_PARSE_TYPE_BUFF, TLS_PARSE_FORMAT_ASN1);
    BSL_SAL_CleanseData(encoded, len);
    free(encoded);
    ret = key == NULL ? HITLS_CFG_ERR_LOAD_KEY_BUFFER :
        HITLS_CFG_SetTlcpPrivateKey(config, key, false, encryption);
    if (ret != HITLS_SUCCESS) {
        if (key != NULL) {
            (void)HITLS_CFG_FreeKey(config, key);
        }
        ThrowHitlsError(env, NULL, encryption ? "loading encryption private key" : "loading signing private key",
            ret, false);
        return false;
    }
    return true;
}

/* Adds CA certificates to the pair that was installed last. Returns false with an exception pending on failure. */
static bool AddTlcpIssuers(JNIEnv *env, HITLS_Config *config, jobjectArray issuers)
{
    jsize count = issuers == NULL ? 0 : (*env)->GetArrayLength(env, issuers);
    for (jsize i = 0; i < count; i++) {
        jbyteArray der = (jbyteArray)(*env)->GetObjectArrayElement(env, issuers, i);
        HITLS_CERT_X509 *cert = ParseCert(env, config, der, "loading chain certificate");
        if (der != NULL) {
            (*env)->DeleteLocalRef(env, der);
        }
        if (cert == NULL) {
            return false;
        }
        int32_t ret = HITLS_CFG_AddChainCert(config, cert, false);
        if (ret != HITLS_SUCCESS) {
            (void)HITLS_CFG_FreeCert(config, cert);
            ThrowHitlsError(env, NULL, "loading chain certificate", ret, false);
            return false;
        }
    }
    return true;
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connSetTlcpCertificates(JNIEnv *env, jclass cls,
    jlong handle, jbyteArray signCertificate, jbyteArray signKey, jbyteArray encCertificate, jbyteArray encKey,
    jobjectArray issuers)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    if (!conn->isTlcp || signCertificate == NULL || signKey == NULL ||
        (encCertificate == NULL) != (encKey == NULL)) {
        ThrowByName(env, "java/lang/IllegalArgumentException",
            "a TLCP connection takes a signing certificate and maybe an encryption certificate, each with its key");
        return;
    }
    HITLS_Config *config = (HITLS_Config *)(uintptr_t)HITLS_GetConfig(conn->ctx);
    /* Both certificates of a pair share one slot, and the chain attaches to that slot. */
    if (!SetTlcpCertificate(env, config, signCertificate, signKey, false) ||
        (encCertificate != NULL && !SetTlcpCertificate(env, config, encCertificate, encKey, true)) ||
        !AddTlcpIssuers(env, config, issuers)) {
        /* Half a pair must not be used. */
        (void)HITLS_RemoveCertAndKey(conn->ctx);
    }
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_connClearCertificates(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return;
    }
    (void)HITLS_RemoveCertAndKey(conn->ctx);
    BSL_ERR_ClearError();
}

/* ---- handshake and record I/O ----------------------------------------------------------- */

JNIEXPORT jlong JNICALL Java_org_openhitls_crypto_core_TlsNative_connDoHandshake(JNIEnv *env, jclass cls,
    jlong handle, jobject callbacks, jobject srcDirect, jbyteArray srcArray, jint srcOff, jint srcLen)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL || !SetInbound(env, conn, srcDirect, srcArray, srcOff, srcLen)) {
        return 0;
    }
    EnterCall(conn, env, callbacks);
    uint32_t written = conn->dgramWritten;
    const Datagram *queued = conn->dgramTail;
    int32_t ret = conn->isClient ? HITLS_Connect(conn->ctx) : HITLS_Accept(conn->ctx);
    LeaveCall(conn);
    if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY && conn->dgramWritten == written) {
        RepeatHelloVerifyRequest(conn);
    } else if (ret == HITLS_SUCCESS && conn->dgramWritten != written) {
        KeepLastFlight(conn, queued);
    }
    uint32_t consumed = conn->inOff;
    ClearInbound(conn);
    int32_t status = ResultStatus(env, conn, conn->isClient ? "HITLS_Connect" : "HITLS_Accept", ret, true);
    return status < 0 ? 0 : PackResult(status, consumed, 0);
}

JNIEXPORT jlong JNICALL Java_org_openhitls_crypto_core_TlsNative_connRead(JNIEnv *env, jclass cls, jlong handle,
    jobject callbacks, jobject srcDirect, jbyteArray srcArray, jint srcOff, jint srcLen,
    jobject dstDirect, jbyteArray dstArray, jint dstOff, jint dstLen)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    if (dstLen < 0) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "negative destination length");
        return 0;
    }
    uint8_t *dst = NULL;
    uint32_t dstCap = (uint32_t)dstLen;
    if (dstArray != NULL) {
        /* One record never decrypts to more than MAX_PLAINTEXT_LEN bytes. */
        if (dstCap > MAX_PLAINTEXT_LEN) {
            dstCap = MAX_PLAINTEXT_LEN;
        }
        if (!EnsureScratch(&conn->plainScratch, &conn->plainScratchCap, dstCap == 0 ? 1 : dstCap)) {
            ThrowOutOfMemory(env);
            return 0;
        }
        dst = conn->plainScratch;
    } else if (dstDirect != NULL) {
        dst = DirectRegion(env, dstDirect, dstOff, dstLen);
        if (dst == NULL) {
            return 0;
        }
    } else {
        ThrowByName(env, "java/lang/IllegalArgumentException", "missing destination buffer");
        return 0;
    }
    if (!SetInbound(env, conn, srcDirect, srcArray, srcOff, srcLen)) {
        return 0;
    }

    uint32_t readLen = 0;
    uint32_t written = conn->dgramWritten;
    WatchForRepeatedFinished(conn);
    EnterCall(conn, env, callbacks);
    int32_t ret = HITLS_Read(conn->ctx, dst, dstCap, &readLen);
    LeaveCall(conn);
    uint32_t consumed = conn->inOff;
    ClearInbound(conn);

    if (ret != HITLS_SUCCESS) {
        readLen = 0;
    }
    if (dstArray != NULL && readLen > 0) {
        if (conn->pendingException == NULL) {
            (*env)->SetByteArrayRegion(env, dstArray, dstOff, (jsize)readLen, (const jbyte *)dst);
        }
        BSL_SAL_CleanseData(dst, readLen);
        if ((*env)->ExceptionCheck(env)) {
            return 0;
        }
    }
    int32_t status = ResultStatus(env, conn, "HITLS_Read", ret, false);
    if (status == STATUS_OK || status == STATUS_WANT_READ) {
        AnswerRepeatedFinished(conn, readLen > 0, conn->dgramWritten != written);
    }
    return status < 0 ? 0 : PackResult(status, consumed, readLen);
}

JNIEXPORT jlong JNICALL Java_org_openhitls_crypto_core_TlsNative_connWrite(JNIEnv *env, jclass cls, jlong handle,
    jobject callbacks, jobject srcDirect, jbyteArray srcArray, jint srcOff, jint srcLen)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    if (srcLen <= 0) {
        return PackResult(STATUS_OK, 0, 0);
    }
    /* HITLS_Write packs a single record per call, so there is no point in offering more. */
    uint32_t maxWrite = 0;
    if (HITLS_GetMaxWriteSize(conn->ctx, &maxWrite) != HITLS_SUCCESS || maxWrite == 0 ||
        maxWrite > MAX_PLAINTEXT_LEN) {
        BSL_ERR_ClearError();
        maxWrite = MAX_PLAINTEXT_LEN;
    }
    uint32_t len = (uint32_t)srcLen < maxWrite ? (uint32_t)srcLen : maxWrite;
    const uint8_t *src = NULL;
    if (srcArray != NULL) {
        if (!EnsureScratch(&conn->plainScratch, &conn->plainScratchCap, len)) {
            ThrowOutOfMemory(env);
            return 0;
        }
        (*env)->GetByteArrayRegion(env, srcArray, srcOff, (jsize)len, (jbyte *)conn->plainScratch);
        if ((*env)->ExceptionCheck(env)) {
            return 0;
        }
        src = conn->plainScratch;
    } else if (srcDirect != NULL) {
        src = DirectRegion(env, srcDirect, srcOff, (jint)len);
        if (src == NULL) {
            return 0;
        }
    } else {
        ThrowByName(env, "java/lang/IllegalArgumentException", "missing source buffer");
        return 0;
    }

    uint32_t written = 0;
    ClearInbound(conn);
    EnterCall(conn, env, callbacks);
    int32_t ret = HITLS_Write(conn->ctx, src, len, &written);
    LeaveCall(conn);
    if (srcArray != NULL) {
        BSL_SAL_CleanseData(conn->plainScratch, len);
    }
    if (ret != HITLS_SUCCESS) {
        written = 0;
    }
    int32_t status = ResultStatus(env, conn, "HITLS_Write", ret, false);
    return status < 0 ? 0 : PackResult(status, written, 0);
}

JNIEXPORT jint JNICALL Java_org_openhitls_crypto_core_TlsNative_connShutdown(JNIEnv *env, jclass cls, jlong handle,
    jobject callbacks)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    ClearInbound(conn);
    EnterCall(conn, env, callbacks);
    int32_t ret = HITLS_Close(conn->ctx);
    LeaveCall(conn);
    int32_t status = ResultStatus(env, conn, "HITLS_Close", ret, false);
    return status < 0 ? 0 : status;
}

JNIEXPORT jboolean JNICALL Java_org_openhitls_crypto_core_TlsNative_connDtlsHandleTimeout(JNIEnv *env, jclass cls,
    jlong handle, jobject callbacks)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL || !conn->isDtls) {
        return JNI_FALSE;
    }
    ClearInbound(conn);
    EnterCall(conn, env, callbacks);
    int32_t ret = HITLS_DtlsProcessTimeout(conn->ctx);
    LeaveCall(conn);
    if (RethrowStashed(env, conn)) {
        return JNI_FALSE;
    }
    if (ret == HITLS_SUCCESS) {
        return JNI_TRUE;
    }
    if (ret == HITLS_MSG_HANDLE_DTLS_RETRANSMIT_NOT_TIMEOUT || ret == HITLS_MSG_HANDLE_ERR_WITHOUT_TIMEOUT_ACTION ||
        ret == HITLS_REC_NORMAL_IO_BUSY || ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY) {
        BSL_ERR_ClearError();
        return JNI_FALSE;
    }
    ThrowHitlsError(env, conn, "HITLS_DtlsProcessTimeout", ret, true);
    return JNI_FALSE;
}

static uint32_t TlsRecordLength(const uint8_t *data, uint32_t available)
{
    if (available < TLS_RECORD_HEADER_LEN) {
        return 0;
    }
    uint32_t len = TLS_RECORD_HEADER_LEN + ReadUint16(data + 3);
    return len <= available ? len : 0;
}

JNIEXPORT jint JNICALL Java_org_openhitls_crypto_core_TlsNative_connPendingOutbound(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    if (conn->isDtls) {
        return conn->dgramHead == NULL ? 0 : (jint)conn->dgramHead->len;
    }
    return conn->outLen == 0 ? 0 : (jint)TlsRecordLength(conn->out + conn->outOff, conn->outLen);
}

JNIEXPORT jint JNICALL Java_org_openhitls_crypto_core_TlsNative_connDrainOutbound(JNIEnv *env, jclass cls,
    jlong handle, jobject dstDirect, jbyteArray dstArray, jint dstOff, jint dstLen)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    if (dstLen < 0) {
        ThrowByName(env, "java/lang/IllegalArgumentException", "negative destination length");
        return 0;
    }
    const uint8_t *data;
    uint32_t len;
    if (conn->isDtls) {
        if (conn->dgramHead == NULL) {
            return 0;
        }
        if (conn->dgramHead->len > (uint32_t)dstLen) {
            return -1;
        }
        data = conn->dgramHead->data;
        len = conn->dgramHead->len;
    } else {
        if (conn->outLen == 0) {
            return 0;
        }
        data = conn->out + conn->outOff;
        uint32_t limit = conn->outLen < (uint32_t)dstLen ? conn->outLen : (uint32_t)dstLen;
        len = 0;
        while (len < limit) {
            uint32_t record = TlsRecordLength(data + len, limit - len);
            if (record == 0) {
                break;
            }
            len += record;
        }
        if (len == 0) {
            return -1;
        }
    }
    if (dstArray != NULL) {
        (*env)->SetByteArrayRegion(env, dstArray, dstOff, (jsize)len, (const jbyte *)data);
        if ((*env)->ExceptionCheck(env)) {
            return 0;
        }
    } else if (dstDirect != NULL) {
        uint8_t *dst = DirectRegion(env, dstDirect, dstOff, (jint)len);
        if (dst == NULL) {
            return 0;
        }
        memcpy(dst, data, len);
    } else {
        ThrowByName(env, "java/lang/IllegalArgumentException", "missing destination buffer");
        return 0;
    }
    if (conn->isDtls) {
        DatagramPop(conn);
    } else {
        conn->outOff += len;
        conn->outLen -= len;
        if (conn->outLen == 0) {
            conn->outOff = 0;
            if (conn->outCap > OUT_QUEUE_KEEP_LIMIT) {
                free(conn->out);
                conn->out = NULL;
                conn->outCap = 0;
            }
        }
    }
    return (jint)len;
}

JNIEXPORT jint JNICALL Java_org_openhitls_crypto_core_TlsNative_connPendingPlaintext(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    return (jint)HITLS_GetReadPendingBytes(conn->ctx);
}

JNIEXPORT jboolean JNICALL Java_org_openhitls_crypto_core_TlsNative_connHasBufferedInbound(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return JNI_FALSE;
    }
    bool pending = false;
    if (HITLS_ReadHasPending(conn->ctx, &pending) != HITLS_SUCCESS) {
        BSL_ERR_ClearError();
        return JNI_FALSE;
    }
    return pending ? JNI_TRUE : JNI_FALSE;
}

/* ---- connection state ------------------------------------------------------------------- */

JNIEXPORT jint JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetVersion(JNIEnv *env, jclass cls, jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    uint16_t version = 0;
    if (HITLS_GetNegotiatedVersion(conn->ctx, &version) != HITLS_SUCCESS) {
        BSL_ERR_ClearError();
        return 0;
    }
    return (jint)version;
}

JNIEXPORT jint JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetCipherSuite(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    uint16_t cipherSuite = 0;
    const HITLS_Cipher *cipher = HITLS_GetCurrentCipher(conn->ctx);
    if (cipher == NULL || HITLS_CFG_GetCipherSuite(cipher, &cipherSuite) != HITLS_SUCCESS) {
        BSL_ERR_ClearError();
        return 0;
    }
    return (jint)cipherSuite;
}

JNIEXPORT jobjectArray JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetPeerCertificates(JNIEnv *env,
    jclass cls, jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return NULL;
    }
    HITLS_CERT_Chain *chain = HITLS_GetPeerCertChain(conn->ctx);
    BSL_ERR_ClearError();
    if (chain != NULL && BSL_LIST_COUNT(chain) > 0) {
        return CertListToJava(env, chain);
    }
    /* A session restored from a ticket knows the peer's own certificate but not its chain. */
    HITLS_X509_Cert *leaf = (HITLS_X509_Cert *)HITLS_GetPeerCertificate(conn->ctx);
    BSL_ERR_ClearError();
    if (leaf == NULL) {
        return NULL;
    }
    jobjectArray result = NULL;
    jbyteArray der = CertToJava(env, leaf);
    HITLS_X509_CertFree(leaf);
    if (der != NULL) {
        result = (*env)->NewObjectArray(env, 1, g_byteArrayClass, NULL);
        if (result != NULL) {
            (*env)->SetObjectArrayElement(env, result, 0, der);
        }
        (*env)->DeleteLocalRef(env, der);
    }
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetLocalCertificate(JNIEnv *env,
    jclass cls, jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return NULL;
    }
    return CertToJava(env, (HITLS_X509_Cert *)HITLS_GetCertificate(conn->ctx));
}

JNIEXPORT jobjectArray JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetPeerCAList(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return NULL;
    }
    HITLS_TrustedCAList *list = HITLS_GetPeerCAList(conn->ctx);
    int32_t total = BSL_LIST_COUNT(list);
    if (list == NULL || total <= 0) {
        return NULL;
    }
    jsize count = 0;
    for (BslListNode *node = BSL_LIST_FirstNode(list); node != NULL; node = BSL_LIST_GetNextNode(list, node)) {
        const HITLS_TrustedCANode *ca = (const HITLS_TrustedCANode *)BSL_LIST_GetData(node);
        if (ca != NULL && ca->caType == HITLS_TRUSTED_CA_X509_NAME && ca->data != NULL && ca->dataSize > 0) {
            count++;
        }
    }
    if (count == 0) {
        return NULL;
    }
    jobjectArray result = (*env)->NewObjectArray(env, count, g_byteArrayClass, NULL);
    if (result == NULL) {
        return NULL;
    }
    jsize index = 0;
    for (BslListNode *node = BSL_LIST_FirstNode(list); node != NULL && index < count;
        node = BSL_LIST_GetNextNode(list, node)) {
        const HITLS_TrustedCANode *ca = (const HITLS_TrustedCANode *)BSL_LIST_GetData(node);
        if (ca == NULL || ca->caType != HITLS_TRUSTED_CA_X509_NAME || ca->data == NULL || ca->dataSize == 0) {
            continue;
        }
        jbyteArray name = (*env)->NewByteArray(env, (jsize)ca->dataSize);
        if (name == NULL) {
            return NULL;
        }
        (*env)->SetByteArrayRegion(env, name, 0, (jsize)ca->dataSize, (const jbyte *)ca->data);
        (*env)->SetObjectArrayElement(env, result, index++, name);
        (*env)->DeleteLocalRef(env, name);
    }
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetAlpnSelected(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return NULL;
    }
    uint8_t *proto = NULL;
    uint32_t protoLen = 0;
    if (HITLS_GetSelectedAlpnProto(conn->ctx, &proto, &protoLen) != HITLS_SUCCESS || proto == NULL || protoLen == 0) {
        BSL_ERR_ClearError();
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)protoLen);
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)protoLen, (const jbyte *)proto);
    }
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetSessionId(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return NULL;
    }
    uint8_t id[HITLS_SESSION_ID_MAX_SIZE];
    uint32_t idLen = (uint32_t)sizeof(id);
    HITLS_Session *session = HITLS_GetSession(conn->ctx);
    if (session == NULL || HITLS_SESS_GetSessionId(session, id, &idLen) != HITLS_SUCCESS || idLen > sizeof(id)) {
        BSL_ERR_ClearError();
        idLen = 0;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)idLen);
    if (result != NULL && idLen > 0) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)idLen, (const jbyte *)id);
    }
    return result;
}

JNIEXPORT jboolean JNICALL Java_org_openhitls_crypto_core_TlsNative_connIsSessionReused(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return JNI_FALSE;
    }
    bool reused = false;
    if (HITLS_IsSessionReused(conn->ctx, &reused) != HITLS_SUCCESS) {
        BSL_ERR_ClearError();
        return JNI_FALSE;
    }
    return reused ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL Java_org_openhitls_crypto_core_TlsNative_connGetMaxWriteSize(JNIEnv *env, jclass cls,
    jlong handle)
{
    (void)cls;
    TlsConn *conn = ConnFromHandle(env, handle);
    if (conn == NULL) {
        return 0;
    }
    uint32_t len = 0;
    if (HITLS_GetMaxWriteSize(conn->ctx, &len) != HITLS_SUCCESS) {
        BSL_ERR_ClearError();
        return 0;
    }
    return (jint)len;
}

/* ---- sessions --------------------------------------------------------------------------- */

JNIEXPORT jlong JNICALL Java_org_openhitls_crypto_core_TlsNative_sessionDup(JNIEnv *env, jclass cls, jlong session)
{
    (void)env;
    (void)cls;
    return (jlong)(uintptr_t)HITLS_SESS_Dup((HITLS_Session *)(uintptr_t)session);
}

JNIEXPORT void JNICALL Java_org_openhitls_crypto_core_TlsNative_sessionFree(JNIEnv *env, jclass cls, jlong session)
{
    (void)env;
    (void)cls;
    if (session != 0) {
        HITLS_SESS_Free((HITLS_Session *)(uintptr_t)session);
    }
}

JNIEXPORT jboolean JNICALL Java_org_openhitls_crypto_core_TlsNative_sessionIsResumable(JNIEnv *env, jclass cls,
    jlong session)
{
    (void)env;
    (void)cls;
    if (session == 0) {
        return JNI_FALSE;
    }
    return HITLS_SESS_IsResumable((const HITLS_Session *)(uintptr_t)session) ? JNI_TRUE : JNI_FALSE;
}
