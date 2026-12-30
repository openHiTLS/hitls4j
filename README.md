# HiTLS4J

English | [简体中文](README-zh.md)

HiTLS4J is a Java Cryptography Extension (JCE) provider that wraps the native openHiTLS cryptographic library. It provides a complete implementation of the JCE API, allowing Java applications to use the cryptographic algorithms provided by openHiTLS through standard Java security interfaces.

The provider also implements JSSE (`SSLContext`) on top of the openHiTLS protocol stack, so TLS 1.3, TLS 1.2, DTLS 1.3, DTLS 1.2, TLCP 1.1 and DTLCP 1.1 are available through the standard `javax.net.ssl` API.

## Overview

HiTLS4J integrates the openHiTLS cryptographic library with Java applications through JNI (Java Native Interface). It implements a JCE provider that can be registered with the Java Security framework, enabling the use of various cryptographic algorithms through standard Java APIs.

## Features

HiTLS4J provides the following cryptographic functionalities:

### Symmetric Ciphers
- **AES**: Supports ECB, CBC, CTR, and GCM modes with various padding options
- **SM4**: Supports ECB, CBC, CTR, GCM, CFB, OFB, and XTS modes with various padding options

### Asymmetric Ciphers
- **RSA**: Encryption/decryption with PKCS#1 padding
- **SM2**: Chinese standard for elliptic curve-based asymmetric encryption

### Message Digests
- **SHA Family**: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512
- **SHA3 Family**: SHA3-224, SHA3-256, SHA3-384, SHA3-512
- **SM3**: Chinese cryptographic hash function

### Message Authentication Codes (MACs)
- **HMAC**: With all supported hash algorithms (SHA family, SHA3 family, SM3)

### Deterministic Random Bit Generators
- **Hash_DRBG**: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, and SM3
- **CTR_DRBG with derivation function**: AES-128, AES-192, AES-256, and SM4

### Digital Signatures
- **RSA**: With SHA-224, SHA-256, SHA-384, SHA-512, and SM3 hash algorithms
- **RSA-PSS**: Probabilistic Signature Scheme with various hash algorithms
- **DSA**: Digital Signature Algorithm with various hash algorithms
- **ECDSA**: Elliptic Curve Digital Signature Algorithm
- **SM2**: Chinese standard for elliptic curve-based digital signatures

### Key Generation
- **RSA**: Key pair generation
- **DSA**: Key pair generation
- **EC/ECDSA/SM2**: Key pair generation for various curves (secp256r1, secp384r1, secp521r1, sm2p256v1)
- **Symmetric Keys**: Generation for AES and SM4

### TLS, DTLS, TLCP and DTLCP (JSSE)
- **Protocols**: TLS 1.3, TLS 1.2, DTLS 1.3, DTLS 1.2, TLCP 1.1 (GB/T 38636-2020) and DTLCP 1.1 (GM/T 0128-2023), run by the openHiTLS protocol stack
- **API**: `SSLContext`, `SSLEngine`, `SSLSocket`, `SSLServerSocket` and the socket factories; DTLS and DTLCP are available through `SSLEngine`
- **Authentication**: server and client authentication through the standard `X509KeyManager` and `X509TrustManager` interfaces, endpoint identification (`HTTPS`, `LDAPS`)
- **Extensions**: SNI including `SNIMatcher`, ALPN, session resumption
- **Key exchange groups**: hybrid post-quantum groups (X25519MLKEM768 by default, SecP256r1MLKEM768, SecP384r1MLKEM1024), elliptic curves and finite field groups, selected with `SSLParameters.setNamedGroups` or `jdk.tls.namedGroups`

### Provider Integration
- **External openHiTLS providers**: HiTLS4J can load an external openHiTLS provider for algorithms exposed by that provider

## Requirements

- Java 8 or higher
- Maven 3.x
- openHiTLS headers and shared libraries built on the system
- GCC compiler for building the JNI component

## Installation

### Prerequisites

1. Install the openHiTLS library on your system
2. Set the `JAVA_HOME` environment variable to your JDK installation
3. Ensure GCC is available in your PATH

### Building from Source

1. Clone the repository:
   ```
   git clone https://github.com/yourusername/hitls4j.git
   cd hitls4j
   ```

2. Configure the openHiTLS root directory for Maven:
   ```
   export OPENHITLS_ROOT=/path/to/openhitls
   ```

   You can also pass `-Dopenhitls.root=/path/to/openhitls` to Maven, or add
   `-Dopenhitls.root=/path/to/openhitls` to `.mvn/maven.config`.
   This setting is used at build time to find openHiTLS headers and libraries.

3. Build the project:
   ```
   mvn clean package
   ```

The default build only requires openHiTLS. It builds `libhitls_crypto_jni.so`,
copies the required `libhitls_*.so` files into `target/native`, and packages
those native libraries under `META-INF/native` in the JAR. It does not copy or
package external provider libraries.

You can also pass the openHiTLS root directly:

```
mvn clean package -Dopenhitls.root=/path/to/openhitls
```

### Native Library Loading

At runtime, `OPENHITLS_ROOT` and `openhitls.root` are not treated as native
library directories and are not used to locate hitls4j's JNI library.

When running from a local build, pass the complete native output directory:

```
java -Dopenhitls.native.path=target/native ...
```

The directory configured by `openhitls.native.path` must contain both
`libhitls_crypto_jni.so` and the required openHiTLS shared libraries.
If no native path is configured, HiTLS4J falls back to packaged native libraries.
Packaged native libraries are stored directly under `META-INF/native`; each JAR
contains one native build and does not select an architecture-specific
subdirectory at runtime.

### Using External Providers From the JAR

For a normal application, the HiTLS4J JAR provides the Java JCE provider and the
JNI bridge. External openHiTLS providers are loaded separately from a provider
directory on the target machine.

If you use the JAR produced by `mvn package`, the required HiTLS4J/openHiTLS
native libraries are packaged in the JAR and are extracted automatically. If you
run from an unpackaged local build instead, pass `openhitls.native.path` as
described above.

Load the external openHiTLS provider once during application startup, before
creating HiTLS4J cryptographic objects:

```java
import java.security.MessageDigest;
import java.security.Security;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.provider.ProviderConfig;

public final class ProviderExample {
    public static void main(String[] args) throws Exception {
        // Directory containing lib<providerName>.so.
        String providerPath = "/path/to/openhitls/providers";
        String providerName = "custom_hsm";

        ProviderConfig.loadProvider(providerPath, providerName);
        Security.addProvider(new HiTls4jProvider());

        // Use algorithms exposed by the loaded provider.
        MessageDigest md = MessageDigest.getInstance("SM3", HiTls4jProvider.PROVIDER_NAME);
        byte[] digest = md.digest(new byte[] {1, 2, 3});
    }
}
```

Run the application with the HiTLS4J JAR on the classpath:

```
java -cp hitls4j-1.0.jar:your-app.jar com.example.ProviderExample
```

The provider path passed to `ProviderConfig.loadProvider(...)` is the directory
that contains the external provider shared library. For provider name
`custom_hsm`, openHiTLS loads `libcustom_hsm.so` from that directory.

Some external providers need their own configuration, such as hardware SDK
libraries or backend shared libraries. Configure those dependencies according to
the external provider's own rules before starting the JVM. HiTLS4J does not
define provider-specific parameters; `ProviderConfig.loadProvider(...)` only
loads the openHiTLS provider and selects it for later HiTLS4J operations.

Provider lifecycle restrictions:

- Treat `ProviderConfig.loadProvider(...)` and `unloadProvider()` as
  process-wide provider selection operations.
- Only one external provider may be active at a time. Calling
  `loadProvider(...)` while a provider is already loaded fails; provider
  replacement/switching is not supported.
- `unloadProvider()` releases the loaded native provider library context and
  returns new HiTLS4J operations to the default openHiTLS implementation.
- Do not call load or unload concurrently with HiTLS4J cryptographic context
  creation or operations.
- Load and unload external providers only at application quiescent points, before
  worker threads create cryptographic objects and after all cryptographic
  objects created under the loaded provider have been finalized.
- Do not call `unloadProvider()` while any cryptographic object created under the
  loaded provider is live, in use, or awaiting finalization. Pending finalizers
  may still need the provider library context to release native resources.

Use one consistent openHiTLS build across HiTLS4J, the external provider, and
its provider-specific dependencies where possible. Mixing shared libraries built
against different openHiTLS trees can cause provider loading or symbol
resolution failures.

## Usage

### Registering the Provider

```java
import java.security.Security;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// Register the provider
Security.addProvider(new HiTls4jProvider());
```

### Using Symmetric Encryption (SM4)

```java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// Create 128-bit SM4 key
byte[] keyBytes = new byte[16];
new java.security.SecureRandom().nextBytes(keyBytes);

SecretKeySpec key = new SecretKeySpec(keyBytes, "SM4");

// ECB mode with NoPadding
Cipher cipher = Cipher.getInstance("SM4/ECB/NoPadding", HiTls4jProvider.PROVIDER_NAME);
cipher.init(Cipher.ENCRYPT_MODE, key);

// Data must be block-aligned (16 bytes for SM4) when using NoPadding
byte[] plaintext = new byte[32]; // 2 blocks
new java.security.SecureRandom().nextBytes(plaintext);

byte[] ciphertext = cipher.doFinal(plaintext);

// Decrypt
cipher.init(Cipher.DECRYPT_MODE, key);
byte[] decrypted = cipher.doFinal(ciphertext);
```

### Using Symmetric Encryption (AES)

```java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// Create key and IV
byte[] keyBytes = new byte[16]; // 128-bit key
byte[] ivBytes = new byte[16];  // 16-byte IV
// ... initialize key and IV with secure random data

// Create key specification
SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
IvParameterSpec iv = new IvParameterSpec(ivBytes);

// Create and initialize cipher
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", HiTls4jProvider.PROVIDER_NAME);
cipher.init(Cipher.ENCRYPT_MODE, key, iv);

// Encrypt data
byte[] plaintext = "Hello, world!".getBytes();
byte[] ciphertext = cipher.doFinal(plaintext);

// Decrypt data
cipher.init(Cipher.DECRYPT_MODE, key, iv);
byte[] decrypted = cipher.doFinal(ciphertext);
```

### Using Message Digest (SHA-256)

```java
import java.security.MessageDigest;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// Create message digest
MessageDigest md = MessageDigest.getInstance("SHA-256", HiTls4jProvider.PROVIDER_NAME);

// Compute hash
byte[] data = "Hello, world!".getBytes();
byte[] hash = md.digest(data);
```

### Using HMAC

```java
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// Create key
byte[] keyBytes = new byte[32]; // 256-bit key
// ... initialize key with secure random data
SecretKeySpec key = new SecretKeySpec(keyBytes, "HMACSHA256");

// Create and initialize HMAC
Mac mac = Mac.getInstance("HMACSHA256", HiTls4jProvider.PROVIDER_NAME);
mac.init(key);

// Compute HMAC
byte[] data = "Hello, world!".getBytes();
byte[] hmac = mac.doFinal(data);
```

### Using PBKDF2

```java
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.SecureRandom;
import java.util.Arrays;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

char[] password = "password".toCharArray();
byte[] salt = new byte[16];
new SecureRandom().nextBytes(salt);
PBEKeySpec keySpec = new PBEKeySpec(password, salt, 100_000, 256);
SecretKey key = null;
byte[] derivedKey = null;
try {
    SecretKeyFactory factory = SecretKeyFactory.getInstance(
            "PBKDF2WithHmacSHA256", HiTls4jProvider.PROVIDER_NAME);
    key = factory.generateSecret(keySpec);
    derivedKey = key.getEncoded();
    // Use derivedKey.
} finally {
    if (derivedKey != null) {
        Arrays.fill(derivedKey, (byte) 0);
    }
    keySpec.clearPassword();
    Arrays.fill(password, '\0');
    if (key != null) {
        key.destroy();
    }
}
```

### Using DRBG

```java
import java.security.SecureRandom;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// The standard JCA name selects Hash_DRBG with SHA-256.
SecureRandom random = SecureRandom.getInstance(
        "DRBG", HiTls4jProvider.PROVIDER_NAME);
byte[] nonce = new byte[32];
random.nextBytes(nonce);

// Provider-specific names select an explicit openHiTLS DRBG mechanism.
SecureRandom sm4Drbg = SecureRandom.getInstance(
        "CTR-DRBG-SM4", HiTls4jProvider.PROVIDER_NAME);
byte[] keyMaterial = sm4Drbg.generateSeed(32);
```

HiTLS4J targets Java 8, so it implements the Java 8 `SecureRandomSpi`
contract. The standard `DRBG` service name introduced by later JCA standard-name
specifications is supported, while the Java 9 `DrbgParameters` overloads are not
part of the Java 8 API. Explicit mechanism names are HiTLS4J provider extensions.

### Using RSA Signatures

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// Generate key pair
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(2048);
KeyPair keyPair = keyGen.generateKeyPair();

// Create and initialize signature
Signature signature = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
signature.initSign(keyPair.getPrivate());

// Sign data
byte[] data = "Hello, world!".getBytes();
signature.update(data);
byte[] signatureBytes = signature.sign();

// Verify signature
signature.initVerify(keyPair.getPublic());
signature.update(data);
boolean valid = signature.verify(signatureBytes);
```

### RSA Key Encoding and Decoding

RSA key import and export are part of the HiTLS4J provider contract. RSA public
keys support X.509 `SubjectPublicKeyInfo` encoding, and RSA private keys use
PKCS#8 encoding. Encoded RSA keys are accepted through standard JCE key
specifications such as `X509EncodedKeySpec`, `PKCS8EncodedKeySpec`,
`RSAPublicKeySpec`, and `RSAPrivateKeySpec`.

RSA public key DER operations and RSA private key PKCS#8 encoding use the
openHiTLS key codec APIs (`CRYPT_EAL_EncodeBuffKey` and
`CRYPT_EAL_DecodeBuffKey`). RSA private keys with `n`, `e`, and `d` but without
CRT parameters are PKCS#8 encodable and decodable. Minimal private keys imported
from `RSAPrivateKeySpec` with only `n` and `d` keep the public exponent unknown;
HiTLS4J does not synthesize 65537 for those keys, does not advertise a PKCS#8
encoding for them, and rejects private-key operations that require `e`. HiTLS4J
does not require vendor-specific JDK providers, such as `SunRsaSign`, for RSA
key parsing or re-encoding.

### Using ECDSA Signatures

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// Generate key pair
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ECDSA", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(new ECGenParameterSpec("secp256r1"));
KeyPair keyPair = keyGen.generateKeyPair();

// Create and initialize signature
Signature signature = Signature.getInstance("SHA256withECDSA", HiTls4jProvider.PROVIDER_NAME);
signature.initSign(keyPair.getPrivate());

// Sign data
byte[] data = "Hello, world!".getBytes();
signature.update(data);
byte[] signatureBytes = signature.sign();

// Verify signature
signature.initVerify(keyPair.getPublic());
signature.update(data);
boolean valid = signature.verify(signatureBytes);
```

### EC Key Encoding and Decoding

HiTLS4J registers generic `EC` key generation, key factory, and algorithm
parameters services for compatibility. It also registers explicit `ECDSA` and
`SM2` key pair generator and key factory services for curve-family specific use.
EC algorithm parameters are exposed through the generic `EC` service. `ECDSA`
accepts `secp256r1`, `secp384r1`, and `secp521r1`; `SM2` accepts `sm2p256v1`;
generic `EC` accepts all supported EC curves.

EC public keys can be imported and exported with X.509
`SubjectPublicKeyInfo`, and EC private keys can be imported and exported with
PKCS#8. The EC key factory parses named-curve OIDs and rejects encoded keys
whose curve family does not match the requested factory, such as importing an
SM2 key through the `ECDSA` factory.

EC algorithm parameters can be imported and exported as DER named-curve object
identifiers for `secp256r1`, `secp384r1`, `secp521r1`, and `sm2p256v1`.

Standard JDK EC public and private key objects are accepted by the ECDSA
signature implementation. This allows certificates parsed by Java's default
`CertificateFactory` to be verified with HiTLS4J signatures when the
certificate uses a supported ECDSA curve. HiTLS4J does not implement its own
X.509 `CertificateFactory`; use the JDK `CertificateFactory` for certificate
parsing.

### Using MLDSA
```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import org.openhitls.crypto.jce.spec.MLDSAGenParameterSpec;
import org.openhitls.crypto.jce.HiTls4jProvider;
import static org.junit.jupiter.api.Assertions.assertTrue;

// Generate key pair
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-DSA", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(new MLDSAGenParameterSpec("ML-DSA-44"), new SecureRandom());
KeyPair keyPair = keyGen.generateKeyPair();

// Sign data
byte[] data = "Hello, world!".getBytes();
Signature signer = Signature.getInstance("SHA256withMLDSA", HiTls4jProvider.PROVIDER_NAME);
signer.initSign(keyPair.getPrivate());
signer.update(data);
byte[] signature = signer.sign();

// Verify signature
signer.initVerify(keyPair.getPublic());
signer.update(data);
boolean verified = signer.verify(signature);
```

### Using MLKEM

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.KeyAgreement;
import org.openhitls.crypto.jce.spec.MLKEMGenParameterSpec;
import org.openhitls.crypto.jce.spec.MLKEMCiphertextKey;
import org.openhitls.crypto.jce.HiTls4jProvider;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;

// Generate key pair
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-KEM", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(new MLKEMGenParameterSpec("ML-KEM-512"), new SecureRandom());
KeyPair keyPair = keyGen.generateKeyPair();

// Encapsulation side
KeyAgreement kaSender = KeyAgreement.getInstance("ML-KEM", HiTls4jProvider.PROVIDER_NAME);
kaSender.init(keyPair.getPublic());
byte[] ciphertext = kaSender.doPhase(null, true).getEncoded();
byte[] senderSharedKey = kaSender.generateSecret();

// Decapsulation side
KeyAgreement kaReceiver = KeyAgreement.getInstance("ML-KEM", HiTls4jProvider.PROVIDER_NAME);
kaReceiver.init(keyPair.getPrivate());
kaReceiver.doPhase(new MLKEMCiphertextKey(ciphertext), true);
byte[] receiverSharedKey = kaReceiver.generateSecret();
```

### Using TLS (JSSE)

The provider registers `SSLContext` implementations. Key managers and trust managers are the
standard ones, for example those created by the JDK's `KeyManagerFactory` and `TrustManagerFactory`.

Client:

```java
KeyStore trustStore = KeyStore.getInstance("PKCS12");
try (InputStream in = new FileInputStream("truststore.p12")) {
    trustStore.load(in, trustStorePassword);
}
TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
tmf.init(trustStore);

SSLContext context = SSLContext.getInstance("TLS", HiTls4jProvider.PROVIDER_NAME);
context.init(null, tmf.getTrustManagers(), null);

try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket("example.com", 443)) {
    SSLParameters parameters = socket.getSSLParameters();
    parameters.setEndpointIdentificationAlgorithm("HTTPS");
    socket.setSSLParameters(parameters);
    socket.startHandshake();

    OutputStream out = socket.getOutputStream();
    InputStream in = socket.getInputStream();
    // exchange application data
}
```

Server:

```java
KeyStore keyStore = KeyStore.getInstance("PKCS12");
try (InputStream in = new FileInputStream("server.p12")) {
    keyStore.load(in, keyStorePassword);
}
KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
kmf.init(keyStore, keyStorePassword);

SSLContext context = SSLContext.getInstance("TLS", HiTls4jProvider.PROVIDER_NAME);
context.init(kmf.getKeyManagers(), null, null);

try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(8443)) {
    try (SSLSocket socket = (SSLSocket) server.accept()) {
        // exchange application data
    }
}
```

The same context creates `SSLEngine` instances with `context.createSSLEngine(host, port)`, and its
socket factory can be handed to other APIs, for example
`HttpsURLConnection.setSSLSocketFactory(context.getSocketFactory())`. Protocols, cipher suites,
server names, SNI matchers and ALPN protocols are configured through `SSLParameters` as usual.

To make this the default JSSE implementation of the JVM, register the provider ahead of the JDK's:

```java
Security.insertProviderAt(new HiTls4jProvider(), 1);
SSLContext context = SSLContext.getDefault();
```

The `Default` context reads the `javax.net.ssl.keyStore*` system properties and uses the default
trust manager factory.

### Using DTLS (JSSE)

DTLS is used through `SSLEngine`; the application moves the datagrams.

```java
SSLContext context = SSLContext.getInstance("DTLS", HiTls4jProvider.PROVIDER_NAME);
context.init(keyManagers, trustManagers, null);

SSLEngine engine = context.createSSLEngine(peerHost, peerPort);
engine.setUseClientMode(true);

SSLParameters parameters = engine.getSSLParameters();
parameters.setMaximumPacketSize(1200); // Java 9 or later
engine.setSSLParameters(parameters);

ByteBuffer datagram = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
ByteBuffer plaintext = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
```

- Every `wrap` call produces at most one datagram, and every `unwrap` call takes one datagram.
- On Java 9 and later, `SSLParameters.setMaximumPacketSize` sets the target size of outgoing
  TLS records or DTLS datagrams. Zero restores the default. DTLS defaults to 1472 bytes and
  requires at least 208 bytes. TLS handshake fragments have a minimum configurable limit of
  512 plaintext bytes. A TLS `wrap` call may return several records.
- DTLS handshake retransmissions are enabled by default. If no datagram arrives during
  `NEED_UNWRAP`, call `wrap` to resend the last flight once the timer expires. On Java 9
  and later, set `SSLParameters.setEnableRetransmissions(false)` before the handshake to disable retries.
- With retransmissions enabled, a repeated Finished can trigger a retry of the last DTLS 1.2
  flight. If `unwrap` reports `NEED_WRAP` after the handshake, call `wrap` and send its datagrams.
- A DTLS server binds its HelloVerifyRequest cookie to the peer address it was given. Create the
  server engine with `createSSLEngine(peerHost, peerPort)` so the cookie carries that address; an
  engine created without a peer address produces a cookie without address information.

### Using TLCP and DTLCP (JSSE)

The `TLCP` and `DTLCP` contexts run the Chinese transport layer cryptography protocol (GB/T
38636-2020) and its datagram variant (GM/T 0128-2023) with SM2, SM3 and SM4. `TLCP` provides
engines and sockets like `TLS`. `DTLCP` is used through `SSLEngine` like `DTLS`, and the notes above
on datagrams, retransmissions and cookies hold for it. A connection never negotiates between TLS
and TLCP, so a server for both needs two contexts and two ports.

```java
// Ahead of the JDK's own providers, which cannot read SM2 certificates.
Security.insertProviderAt(new HiTls4jProvider(), 1);

// One key store with both keys, here from sign.p12 and enc.p12.
KeyStore keyStore = KeyStore.getInstance("PKCS12");
keyStore.load(null, null);
for (String alias : new String[] {"sign", "enc"}) {
    KeyStore source = KeyStore.getInstance("PKCS12");
    try (InputStream in = new FileInputStream(alias + ".p12")) {
        source.load(in, password);
    }
    keyStore.setKeyEntry(alias, source.getKey(alias, password), password, source.getCertificateChain(alias));
}
KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
kmf.init(keyStore, password);

SSLContext context = SSLContext.getInstance("TLCP", HiTls4jProvider.PROVIDER_NAME);
context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
```

Sockets and engines of this context are used as shown for TLS and DTLS.

| Cipher suite | Name in GB/T 38636 | Value | Enabled by default |
|--------------|--------------------|-------|--------------------|
| `TLS_ECC_SM4_GCM_SM3` | ECC_SM4_GCM_SM3 | 0xE053 | yes |
| `TLS_ECC_SM4_CBC_SM3` | ECC_SM4_CBC_SM3 | 0xE013 | yes |
| `TLS_ECDHE_SM4_GCM_SM3` | ECDHE_SM4_GCM_SM3 | 0xE051 | no |
| `TLS_ECDHE_SM4_CBC_SM3` | ECDHE_SM4_CBC_SM3 | 0xE011 | no |

- The ECC suites encrypt the secret to the encryption key of the server and have no forward secrecy.
- The ECDHE suites agree on a key with the encryption certificates of both sides. They always
  authenticate the client, whatever `setNeedClientAuth` says, and fail with a client that lacks
  either certificate. Enable them where every client has both.

Certificates:

- A server needs two certificates with different SM2 keys: one to sign (key usage
  `digitalSignature` or `nonRepudiation`) and one to encrypt (`keyEncipherment`, `dataEncipherment`
  or `keyAgreement`). The key usage extension tells them apart and is required. The aliases do not matter.
- A client with an ECDHE suite needs both as well. With an ECC suite the signing certificate is
  enough for client authentication.
- The provider starts from the alias the key manager chooses for the key type `EC` and finds the
  other certificate through `getServerAliases` or `getClientAliases`. If there are several pairs, it
  prefers valid certificates, then those with the same issuer or subject, then the chosen alias. A
  key manager that chooses no alias declines to authenticate.
- The provider has to come before `SunEC` in the list of security providers. Otherwise loading the
  key store or the handshake fails with `Unknown named curve: 1.2.156.10197.1.301`. In this position
  the JDK in turn reads EC certificates only if they use a curve of this provider: secp256r1,
  secp384r1, secp521r1 or sm2p256v1.
- The `openssl` command signs SM2 certificates with an empty signer ID by default. This provider
  verifies with the usual ID of GM/T 0009, so the handshake fails with `Signature does not match`. Pass
  the ID wherever a certificate is signed:

  ```bash
  openssl x509 -req -in sign.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sm3 \
    -sigopt distid:1234567812345678 -extfile sign.ext -out sign.crt
  ```

Trust:

- A client asks its trust manager about both certificates of the server. The signing certificate
  goes through the usual methods, including endpoint identification. The encryption certificate goes
  through the two-argument `checkServerTrusted`, without a host name check.
- A server asks its trust manager about the signing certificate of the client. The JDK's trust
  manager turns down every client certificate that cannot sign. If the suite uses the encryption
  certificate, the provider therefore checks it itself: it has to be valid, permitted by the
  algorithm restrictions, and issued by the same CA key as the signing certificate or be a trust anchor.
  Its revocation status is not checked. In all other cases the trust manager decides.
- `SSLSession.getPeerCertificates()` returns the signing certificate, the encryption certificate and
  then the CA certificates. A server leaves out the encryption certificate of a client if the suite
  did not use it, because it has not been checked.
- JDK 8 updates without TLS 1.3 support (seen with 8u152) cannot be used. Their trust manager fails
  on the protocol name, as it does for TLS 1.3 and DTLS.

### Key Exchange Groups (JSSE)

The groups of a connection are set with `SSLParameters.setNamedGroups` (Java 20 or later) or, for
every engine and socket created afterwards, with the system property `jdk.tls.namedGroups`:

```java
SSLParameters parameters = engine.getSSLParameters();
parameters.setNamedGroups(new String[] {"SecP384r1MLKEM1024", "X25519MLKEM768", "x25519"});
engine.setSSLParameters(parameters);
```

```
java -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1 ...
```

| Groups | Used with | Enabled by default |
|--------|-----------|--------------------|
| `X25519MLKEM768` | TLS 1.3, DTLS 1.3 | yes, first |
| `x25519`, `secp256r1`, `secp384r1`, `secp521r1` | all versions | yes |
| `curveSM2` | TLS 1.3 | yes |
| `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192` | TLS 1.3, DTLS 1.3 | yes |
| `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | TLS 1.3, DTLS 1.3 | no |
| `brainpoolP256r1`, `brainpoolP384r1`, `brainpoolP512r1` | TLS 1.2, DTLS 1.2 | no |

- On Java 20 and later, `getSupportedSSLParameters().getNamedGroups()` lists the groups the
  build supports for this protocol family. Groups disabled by `jdk.tls.disabledAlgorithms`
  stay on that list and are removed from the enabled list returned by
  `getSSLParameters().getNamedGroups()`.
- Group rules cover names, key families (`EC`, `XDH`, `DH` or `DiffieHellman`) and key sizes.
  For example, `DH keySize < 3072` excludes `ffdhe2048`. A hybrid group must also pass the
  checks for its classical component, `ML-KEM` and its parameter set (such as `ML-KEM-768`).
- Names are matched without regard to case. Unknown names, names of the other protocol family and
  repetitions are ignored. A list that leaves no group makes the handshake fail before it starts.
- The system property is read when an engine, socket or server socket is created, so it can be
  changed at run time. An empty value means the defaults.
- TLCP and DTLCP have no groups to negotiate. They use `curveSM2`, and the system property does not
  apply to them.
- A client sends a key share for its first group. If that is a hybrid group it adds one for its
  first elliptic curve, which saves a round trip with servers that lack the hybrid group.
- A server goes by kinds of groups (hybrid, elliptic curve, finite field) in the order of its
  list: it takes the first kind it has in common with the client, even if that needs a
  HelloRetryRequest, and within that kind it prefers a group the client sent a key share for. A
  hybrid group ahead of the classic ones is therefore chosen whenever the client supports it.
  Among the groups left, the order of the server decides, or the order of the client if
  `SSLParameters.setUseCipherSuitesOrder(false)` is set.
- (D)TLS 1.2 uses only ECDHE suites and requires a usable curve. The client's list also
  limits the curve of the server's ECDSA certificate. (D)TLS 1.3 can also use finite-field
  or hybrid groups. A version with no usable group is excluded from negotiation.

### JSSE Notes and Limitations

General:

- TLS runs on the default openHiTLS library context. A provider loaded with
  `ProviderConfig.loadProvider(...)` is not used by the protocol stack.
- The private key returned by the key manager is handed to openHiTLS in PKCS#8 form, so
  `PrivateKey.getEncoded()` must return it. Keys that cannot be exported are not supported.
  RSA, EC, SM2 and ML-DSA keys are covered by the tests.
- The `SecureRandom` passed to `SSLContext.init` is ignored; openHiTLS uses its own DRBG.
- PSK and CCM_8 cipher suites are not exposed, nor are the TLCP suites with SM9 or RSA.
- Renegotiation is not supported.
- The provider replies to the peer's `close_notify` automatically. After a local
  `SSLSocket.shutdownOutput()`, the application can still read from the peer.
- An end of stream without the peer's close_notify is a plain end of stream by default. With the
  system property `com.sun.net.ssl.requireCloseNotify` set to `true` it is reported as an
  `SSLProtocolException` instead. The property is read once, when the class is loaded, and
  affects only `SSLSocket`; an `SSLEngine` user decides for itself through `closeInbound()`.
- The security property `jdk.tls.disabledAlgorithms` filters enabled protocols, named groups and
  negotiable cipher suites. Disabled suites also leave the default and supported lists.
  A `-D` system property of the same name has no effect.
  Rules can name a suite component such as `DHE`, `AES_128_CBC` or `SHA1`, or match a suite
  with a pattern such as `TLS_RSA_*` or `TLS_*_CBC_*`. A wildcard outside a pattern starting
  with `TLS_` causes an `ExceptionInInitializerError` on first use. For TLS 1.2 `CBC_SHA`
  suites, both the SHA-1 record MAC and the SHA-256 PRF count. The components of the TLCP suites are
  `ECC` or `ECDHE`, `SM2`, `SM3`, `SM4` and `SM4_GCM` or `SM4_CBC`.
- After a plain `X509TrustManager` accepts a chain, the provider checks certificate signatures,
  public keys, named curves and key sizes against that property. It skips a final certificate listed
  as a trust anchor. To disable a curve, list its name alone, for example `secp256r1`.
  `keySize` supports `<`, `<=`, `>`, `>=`, `==` and `!=`. `denyAfter YYYY-MM-DD`
  takes effect at midnight UTC on that date. Key size and date conditions joined by `&` must
  all hold. Comma-separated rules apply independently. The provider expands
  `include jdk.disabled.namedCurves` once. Both properties accept double quotes around the
  entire list. The names `curveSM2` and `sm2p256v1` refer to the same curve in these rules.
  Unknown condition keywords fail initialization.
  Certificate path conditions such as `jdkCA`, `usage TLSServer` and `usage TLSClient` do not
  restrict certificate keys in this property. Use `jdk.certpath.disabledAlgorithms` for
  certificate restrictions specific to clients or servers.
- The property also filters signature schemes by name, key algorithm, JCA signature algorithm
  and associated curve. It accepts both `rsa_sha224` and `rsa_pkcs1_sha224` for scheme 0x0301.
  Plain names apply to handshake and certificate signatures. Use
  `usage HandshakeSignature` or `usage CertificateSignature` to restrict the scope. For example,
  `rsa_pkcs1_sha1 usage HandshakeSignature` applies only to handshake signatures. Only the first
  condition can set a signature scope. A single `usage` cannot mix signature and certificate path usages.
- At handshake time, `SSLParameters.setAlgorithmConstraints` further limits protocols, cipher
  suites, named groups and signature schemes for that connection. The configured lists stay
  unchanged. The cipher suite callback receives the full suite name. To disable suites by
  component such as `AES`, use `jdk.tls.disabledAlgorithms`.
  For EC groups and signing curves, the provider looks up the curve parameters across providers
  before calling the constraint with `EC`. The parameters are null if no provider can supply them.
  The provider checks local and peer certificates, including those available on
  resumption. It uses the key usage extension for certificate keys and checks the signature
  with the issuer key when available. The native stack controls ephemeral Diffie-Hellman
  parameters. Sessions report the locally permitted certificate signature algorithms.
  The peer list follows the signature schemes in ClientHello or CertificateRequest.
  It is empty if the peer sent no list.
- Host name verification parses addresses as literal byte sequences, with no name lookup: an
  iPAddress entry whose string form is not a literal — the name-constraints subnet form
  `a.b.c.d/m`, which a hostile certificate may carry — is rejected rather than resolved. An
  IPv4-mapped IPv6 literal matches the IPv4 entry of a certificate, and a wildcard covers only the
  whole left-most label and never a multi-label public suffix such as `co.uk`. The suffixes are a
  best-effort subset of the Public Suffix List, and the restriction is applied to every
  certificate rather than only to those that chain to a public CA, as SunJSSE does.
- Signature schemes default to the openHiTLS list. When upgrading openHiTLS, check the names,
  order and JCA mappings in `HiTlsSignatureScheme`. The provider's chain check rejects signatures
  that match no permitted algorithm. `SSLParameters.setSignatureSchemes` and
  the `jdk.tls.client.SignatureSchemes` and `jdk.tls.server.SignatureSchemes` system properties
  are not evaluated.
- `SSLSession.getPeerCertificateChain()` (the deprecated `javax.security.cert` API) is not supported.
- An `SSLContext` throws `IllegalStateException` if it is used before `init`.

Post-quantum:

- Key exchange: the default groups start with the hybrid group X25519MLKEM768, and a client
  sends key shares for it and for x25519. Two endpoints of this provider agree on the hybrid
  group in TLS 1.3 and in DTLS 1.3, and so does a peer that knows it. A peer without it, such as
  SunJSSE of JDK 21, takes x25519. The other hybrid groups of openHiTLS (SecP256r1MLKEM768,
  SecP384r1MLKEM1024) are enabled through the named groups, see above. Their key shares do not
  fit into one DTLS datagram of the default size, so the ClientHello and the ServerHello are
  sent in fragments.
- Certificates: ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys can be used in TLS 1.3 and DTLS 1.3, for
  the server and for client authentication. (D)TLS 1.2 has no signature scheme for them. A key
  manager is asked for the key type `ML-DSA` after the classic types. A server that holds an
  ML-DSA certificate next to an EC or RSA one presents it only to a client that offers the
  ML-DSA signature schemes.
- The keys and the certificate path checks come from the JCA of the runtime. The JDK has ML-DSA
  from Java 24 on, and some update releases of older versions carry it as well (seen with
  OpenJDK 21.0.13 and 17.0.21). The `ML-DSA` keys of this provider have no PKCS#8 encoding and
  cannot be used for TLS.

Session resumption:

- A client offers a cached session only to a connection with the same peer, server name and
  endpoint identification algorithm, because a resumed handshake does not show the certificate to
  the trust manager again.
- If the highest enabled version of a client is (D)TLS 1.2, and in TLCP and DTLCP, openHiTLS takes the
  server name of a resumption ClientHello from the session, and it keeps the name there only if the server
  acknowledged it. Such a client therefore resumes under a server name only if the server
  acknowledged the name; otherwise it does a full handshake.
- A server keeps sessions that were set up with and without required client authentication
  apart. A session offered under the other setting is not resumed: TLS 1.2 falls back to a full
  handshake, TLS 1.3 fails the handshake and the client drops the session.
- After a resumption by ticket a server session contains only the leaf certificate of the client.
- A session carried by a ticket has no identifier on the wire; `SSLSession.getId()` then returns
  an identifier generated locally.
- Both sides remove expired sessions before evicting the earliest completed handshake at capacity.
  The client updates its ID and peer indexes together. The server checks the current timeout
  before each lookup. Application data does not change `SSLSession.getLastAccessedTime()`.
- (D)TLS 1.2, TLCP and DTLCP resume by session ID. For (D)TLS 1.3, the server indexes each ticket by its SHA-256
  digest to recover the original local certificate chain. The native stack verifies the ticket.
  Extending the timeout cannot extend an issued ticket's lifetime. Expiration, eviction or
  `SSLSession.invalidate()` removes the issuing session and prevents its tickets from resuming.

Server side:

- The key manager is asked for the certificates when the first ClientHello arrives, before the
  protocol version and the cipher suite are known (for DTLS also before the cookie exchange). One
  certificate per key type is installed and the stack chooses among them. For TLCP and DTLCP it is
  one pair.
- A requested server name is accepted if it matches an `SNIMatcher` or if no matcher is set.
  openHiTLS puts the acknowledgement into a (D)TLS 1.2 ServerHello only if (D)TLS 1.3 is not
  enabled on the server. In TLCP and DTLCP it always does.

Interoperability:

- The tests use SunJSSE in both roles for TLS 1.3 and TLS 1.2 with engines, sockets and HTTPS.
  They also cover DTLS 1.2 where SunJSSE supports it.
- DTLS 1.3 tests use openHiTLS at both endpoints. The suite has no automated DTLS 1.3
  interoperability test with an independent implementation. The DTLS engine tests can run separately.

  ```bash
  mvn test -Dtest=HiTlsDtlsEngineTest
  ```

- The TLCP and DTLCP tests use openHiTLS at both endpoints as well.

  ```bash
  mvn test -Dtest='HiTlsTlcp*Test,HiTlsDtlcp*Test,TlcpCertificatesTest'
  ```

- Run by hand, outside the test suite: DTLS 1.2 against OpenSSL 3.0 in both roles, also with lost
  datagrams; TLS 1.3 against Go 1.24 and OpenSSL 3.5 with X25519MLKEM768; TLS 1.3 against
  OpenSSL 3.5 with SecP256r1MLKEM768, SecP384r1MLKEM1024 and the ffdhe groups, and with ML-DSA
  certificates. DTLS 1.3 with hybrid groups and ML-DSA was tested only between openHiTLS endpoints.
  TLCP and DTLCP against gotlcp 1.6.3, and TLCP against Tencent Kona 1.0.25, each in both roles with all
  four suites, client authentication, ALPN and session resumption. Kona authenticates clients only
  with both certificates.
- DTLS 1.2 with other implementations needs three corrections to what openHiTLS (seen at commit
  0ca993d) puts on the wire or leaves out. The provider makes them outside the stack, and each of
  them steps aside once the stack does it by itself:
  - A server that openHiTLS sets up for all DTLS versions sends its HelloVerifyRequest under the
    DTLCP version 0x0101 when the library is built with DTLCP. OpenSSL drops such a record and NSS
    rejects it, so the provider puts DTLS 1.0 into these records, as RFC 6347, section 4.2.1 asks.
  - A server that has DTLS 1.3 enabled as well does not answer the ClientHello that a DTLS 1.2
    client sends again after it lost the HelloVerifyRequest. The provider sends the
    HelloVerifyRequest again.
  - The side that sent the last flight of a DTLS 1.2 handshake (the server, or the client of a
    resumed session) answers a repeated Finished of the peer only for about a second after its
    previous flight. A peer that waits a second before it repeats anything, as OpenSSL does, would
    never complete a handshake whose last flight was lost. The provider keeps that flight and sends
    it again; see the note on `NEED_WRAP` under "Using DTLS". It does the same for DTLCP.
- A TLS 1.3 client on openHiTLS sends an alert unencrypted if it is raised while the server's
  first flight is being processed, for example when the server certificate is rejected. Another
  implementation on the server side may then report a decryption error instead of the alert.
- With the default groups a TLS 1.3 client on openHiTLS sends key shares for X25519MLKEM768 and
  x25519. SunJSSE of Java 8 has neither group and asks for a second ClientHello, and it does not
  resume a session after that. Against such a server every TLS 1.3 connection is a full
  handshake; TLS 1.2 sessions are resumed.

## Supported Algorithms

### Cipher Algorithms
- `AES` (with modes: ECB, CBC, CTR, GCM)
- `SM4` (with modes: ECB, CBC, CTR, GCM, CFB, OFB, XTS)
- `RSA`
- `SM2`

### Message Digest Algorithms
- `SHA-1`
- `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`
- `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`
- `SM3`

### MAC Algorithms
- `HMACSHA1`
- `HMACSHA224`, `HMACSHA256`, `HMACSHA384`, `HMACSHA512`
- `HMACSHA3-224`, `HMACSHA3-256`, `HMACSHA3-384`, `HMACSHA3-512`
- `HMACSM3`

### Password-Based Key Derivation Algorithms
- `PBKDF2WithHmacSHA1`
- `PBKDF2WithHmacSHA224`, `PBKDF2WithHmacSHA256`, `PBKDF2WithHmacSHA384`, `PBKDF2WithHmacSHA512`
- `PBKDF2WithHmacSHA3-224`, `PBKDF2WithHmacSHA3-256`, `PBKDF2WithHmacSHA3-384`, `PBKDF2WithHmacSHA3-512`

### Secure Random Algorithms
- `DRBG` (Hash_DRBG with SHA-256)
- `HASH-DRBG-SHA-1`, `HASH-DRBG-SHA-224`, `HASH-DRBG-SHA-256`, `HASH-DRBG-SHA-384`, `HASH-DRBG-SHA-512`
- `HASH-DRBG-SM3`
- `CTR-DRBG-AES-128`, `CTR-DRBG-AES-192`, `CTR-DRBG-AES-256` (derivation function enabled)
- `CTR-DRBG-SM4` (derivation function enabled)

### Signature Algorithms
- `SHA1withRSA`, `SHA224withRSA`, `SHA256withRSA`, `SHA384withRSA`, `SHA512withRSA`, `SM3withRSA`
- RSA aliases: `SHA1withRSAEncryption`, `SHA224withRSAEncryption`, `SHA256withRSAEncryption`, `SHA384withRSAEncryption`, `SHA512withRSAEncryption`
- RSA OID aliases: `1.2.840.113549.1.1.5`, `1.2.840.113549.1.1.14`, `1.2.840.113549.1.1.11`, `1.2.840.113549.1.1.12`, `1.2.840.113549.1.1.13`
- `SHA224withRSA/PSS`, `SHA256withRSA/PSS`, `SHA384withRSA/PSS`, `SHA512withRSA/PSS`
- `SM3withRSA/PSS` is not supported because the native RSA-PSS parameter path rejects SM3.
- `SHA256withECDSA`, `SHA384withECDSA`, `SHA512withECDSA`
- `SM3withSM2`, OID alias `1.2.156.10197.1.501`

### Key Generation Algorithms
- `RSA`
- `DSA`
- `EC` (generic, with curves: secp256r1, secp384r1, secp521r1, sm2p256v1)
- `ECDSA` (with curves: secp256r1, secp384r1, secp521r1)
- `SM2` (with curve: sm2p256v1)
- `AES`
- `SM4`

### PQC Algorithms
- `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`
- `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`
- `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-192f`, `SLH-DSA-SHA2-256s`, `SLH-DSA-SHA2-256f`
- `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f`
- `FrodoKEM-640-SHAKE`, `FrodoKEM-640-AES`, `FrodoKEM-976-SHAKE`, `FrodoKEM-976-AES`, `FrodoKEM-1344-SHAKE`, `FrodoKEM-1344-AES`
- `McEliece-6688128`, `McEliece-6688128f`, `McEliece-6688128pc`, `McEliece-6688128pcf`
- `McEliece-6960119`, `McEliece-6960119f`, `McEliece-6960119pc`, `McEliece-6960119pcf`
- `McEliece-8192128`, `McEliece-8192128f`, `McEliece-8192128pc`, `McEliece-8192128pcf`

### SSLContext Algorithms
- `TLS`, `TLSv1.3`, `Default`: TLSv1.3 and TLSv1.2 enabled
- `TLSv1.2`: TLSv1.2 enabled; TLSv1.3 can be added with `setEnabledProtocols`
- `DTLS`, `DTLSv1.3`: DTLSv1.3 and DTLSv1.2 enabled
- `DTLSv1.2`: DTLSv1.2 enabled; DTLSv1.3 can be added with `setEnabledProtocols`
- `TLCP`, `TLCPv1.1`: TLCPv1.1
- `DTLCP`, `DTLCPv1.1`: DTLCPv1.1

### TLS Cipher Suites
The names are the standard JSSE names, for TLCP those of openHiTLS. A suite is listed as supported only if the loaded openHiTLS build provides it.

Enabled by default:
- TLS 1.3 and DTLS 1.3: `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`
- TLS 1.2 and DTLS 1.2: `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
- TLCP and DTLCP: `TLS_ECC_SM4_GCM_SM3`, `TLS_ECC_SM4_CBC_SM3`

Supported, to be enabled with `setEnabledCipherSuites`:
- `TLS_AES_128_CCM_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_256_CCM`, `TLS_ECDHE_ECDSA_WITH_AES_128_CCM`
- `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256`, `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384`, `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA`, `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`, `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`, `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`
- TLCP and DTLCP: `TLS_ECDHE_SM4_GCM_SM3`, `TLS_ECDHE_SM4_CBC_SM3`

Under [RFC 10015 sections 3 and 4](https://www.rfc-editor.org/rfc/rfc10015.html#section-3),
TLS and DTLS 1.2 never offer or select `TLS_DHE_*` or `TLS_RSA_WITH_*`. This leaves `TLS_ECDHE_RSA_*`
available. The JDK's `jdk.tls.disabledAlgorithms` can disable additional suites.
`setEnabledCipherSuites` and `setSSLParameters` accept and retain known disabled suite names.
The handshake excludes disabled suites and fails with `SSLHandshakeException`
if no usable suite remains. Unknown names and null entries cause `IllegalArgumentException`
and leave the list unchanged.

## License

This project is licensed under the terms of the license included in the repository.

## Acknowledgments

- This project is based on the openHiTLS cryptographic library
- Thanks to all contributors who have helped with the development of this project
