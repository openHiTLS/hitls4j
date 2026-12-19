# HiTLS4J

[English](README.md) | 简体中文

HiTLS4J 是一个 Java 密码学扩展（JCE）提供者，封装了原生 openHiTLS 密码学库。它提供了 JCE API 的完整实现，使 Java 应用能够通过标准 Java 安全接口使用 openHiTLS 提供的密码学算法。

该提供者还在 openHiTLS 协议栈之上实现了 JSSE（`SSLContext`），因此可以通过标准 `javax.net.ssl` API 使用 TLS 1.3、TLS 1.2、DTLS 1.3 和 DTLS 1.2。

## 概述

HiTLS4J 通过 JNI（Java 本地接口）将 openHiTLS 密码学库与 Java 应用集成。它实现了一个可注册到 Java 安全框架的 JCE 提供者，从而能够通过标准 Java API 使用各种密码学算法。

## 特性

HiTLS4J 提供以下密码学功能：

### 对称密码

- **AES**：支持 ECB、CBC、CTR 和 GCM 模式，并支持多种填充选项
- **SM4**：支持 ECB、CBC、CTR、GCM、CFB、OFB 和 XTS 模式，并支持多种填充选项

### 非对称密码

- **RSA**：使用 PKCS#1 填充进行加密和解密
- **SM2**：中国标准的基于椭圆曲线的非对称加密

### 消息摘要

- **SHA 系列**：SHA-1、SHA-224、SHA-256、SHA-384、SHA-512
- **SHA3 系列**：SHA3-224、SHA3-256、SHA3-384、SHA3-512
- **SM3**：中国密码学哈希函数

### 消息认证码（MAC）

- **HMAC**：支持所有受支持的哈希算法（SHA 系列、SHA3 系列、SM3）

### 确定性随机比特生成器

- **Hash_DRBG**：SHA-1、SHA-224、SHA-256、SHA-384、SHA-512 和 SM3
- **带派生函数的 CTR_DRBG**：AES-128、AES-192、AES-256 和 SM4

### 数字签名

- **RSA**：支持 SHA-224、SHA-256、SHA-384、SHA-512 和 SM3 哈希算法
- **RSA-PSS**：使用各种哈希算法的概率签名方案
- **DSA**：使用各种哈希算法的数字签名算法
- **ECDSA**：椭圆曲线数字签名算法
- **SM2**：中国标准的基于椭圆曲线的数字签名

### 密钥生成

- **RSA**：密钥对生成
- **DSA**：密钥对生成
- **EC/ECDSA/SM2**：针对各种曲线的密钥对生成（secp256r1、secp384r1、secp521r1、sm2p256v1）
- **对称密钥**：AES 和 SM4 的密钥生成

### TLS 和 DTLS（JSSE）

- **协议**：TLS 1.3、TLS 1.2、DTLS 1.3 和 DTLS 1.2，由 openHiTLS 协议栈运行
- **API**：`SSLContext`、`SSLEngine`、`SSLSocket`、`SSLServerSocket` 以及套接字工厂；DTLS 通过 `SSLEngine` 使用
- **认证**：通过标准 `X509KeyManager` 和 `X509TrustManager` 接口进行服务器和客户端认证，支持端点标识（`HTTPS`、`LDAPS`）
- **扩展**：SNI（包括 `SNIMatcher`）、ALPN、会话恢复
- **密钥交换组**：混合后量子组（默认 X25519MLKEM768，另有 SecP256r1MLKEM768、SecP384r1MLKEM1024）、椭圆曲线和有限域组，可通过 `SSLParameters.setNamedGroups` 或 `jdk.tls.namedGroups` 选择

### 提供者集成

- **外部 openHiTLS 提供者**：HiTLS4J 可以加载外部 openHiTLS 提供者，以使用该提供者所暴露的算法

## 环境要求

- Java 8 或更高版本
- Maven 3.x
- 系统上已构建的 openHiTLS 头文件和共享库
- 用于构建 JNI 组件的 GCC 编译器

## 安装

### 前置条件

1. 在系统上安装 openHiTLS 库
2. 将 `JAVA_HOME` 环境变量设置为 JDK 安装目录
3. 确保 PATH 中有 GCC

### 从源码构建

1. 克隆仓库：
   ```
   git clone https://github.com/yourusername/hitls4j.git
   cd hitls4j
   ```

2. 为 Maven 配置 openHiTLS 根目录：
   ```
   export OPENHITLS_ROOT=/path/to/openhitls
   ```

   也可以向 Maven 传递 `-Dopenhitls.root=/path/to/openhitls`，或将
   `-Dopenhitls.root=/path/to/openhitls` 添加到 `.mvn/maven.config`。
   该设置用于在构建时查找 openHiTLS 头文件和库。

3. 构建项目：
   ```
   mvn clean package
   ```

默认构建仅需要 openHiTLS。它会构建 `libhitls_crypto_jni.so`，将所需的
`libhitls_*.so` 文件复制到 `target/native`，并将这些本地库打包到 JAR 中的
`META-INF/native` 下。它不会复制或打包外部提供者库。

也可以直接传入 openHiTLS 根目录：

```
mvn clean package -Dopenhitls.root=/path/to/openhitls
```

### 本地库加载

运行时，`OPENHITLS_ROOT` 和 `openhitls.root` 不会被视为本地库目录，也不会用于定位 hitls4j 的 JNI 库。

从本地构建运行时，请传入完整的本地输出目录：

```
java -Dopenhitls.native.path=target/native ...
```

`openhitls.native.path` 配置的目录必须同时包含 `libhitls_crypto_jni.so` 和所需的 openHiTLS 共享库。
如果未配置本地库路径，HiTLS4J 会回退到打包的本地库。
打包的本地库直接存储在 `META-INF/native` 下；每个 JAR 包含一种本地构建，运行时不会选择特定架构的子目录。

### 从 JAR 使用外部提供者

对于普通应用，HiTLS4J JAR 提供 Java JCE 提供者和 JNI 桥接。外部 openHiTLS 提供者在目标机器上从提供者目录单独加载。

如果使用 `mvn package` 生成的 JAR，所需的 HiTLS4J/openHiTLS 本地库已打包在 JAR 中并会自动提取。如果改为从非打包的本地构建运行，请按上述说明传入 `openhitls.native.path`。

在应用启动期间、创建 HiTLS4J 密码学对象之前，加载一次外部 openHiTLS 提供者：

```java
import java.security.MessageDigest;
import java.security.Security;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;
import org.openhitls.crypto.jce.provider.ProviderConfig;

public final class ProviderExample {
    public static void main(String[] args) throws Exception {
        // 包含 lib<providerName>.so 的目录。
        String providerPath = "/path/to/openhitls/providers";
        String providerName = "custom_hsm";

        ProviderConfig.loadProvider(providerPath, providerName);
        Security.addProvider(new HiTls4jProvider());

        // 使用已加载提供者暴露的算法。
        MessageDigest md = MessageDigest.getInstance("SM3", HiTls4jProvider.PROVIDER_NAME);
        byte[] digest = md.digest(new byte[] {1, 2, 3});
    }
}
```

使用类路径中的 HiTLS4J JAR 运行应用：

```
java -cp hitls4j-1.0.jar:your-app.jar com.example.ProviderExample
```

传递给 `ProviderConfig.loadProvider(...)` 的提供者路径是包含外部提供者共享库的目录。对于提供者名称
`custom_hsm`，openHiTLS 会从该目录加载 `libcustom_hsm.so`。

某些外部提供者需要自己的配置，例如硬件 SDK 库或后端共享库。请在启动 JVM 之前，按照外部提供者自身的规则配置这些依赖。HiTLS4J 不定义特定于提供者的参数；`ProviderConfig.loadProvider(...)` 仅加载 openHiTLS 提供者，并将其选中用于后续的 HiTLS4J 操作。

提供者生命周期限制：

- 将 `ProviderConfig.loadProvider(...)` 和 `unloadProvider()` 视为进程范围的提供者选择操作。
- 同一时间只能有一个外部提供者处于活动状态。在已加载提供者的情况下调用
  `loadProvider(...)` 会失败；不支持提供者替换/切换。
- `unloadProvider()` 会释放已加载的本地提供者库上下文，并将新的 HiTLS4J 操作返回给默认 openHiTLS 实现。
- 不要在与 HiTLS4J 密码学上下文创建或操作并发的情况下调用加载或卸载。
- 仅在应用静止点加载和卸载外部提供者：在工作线程创建密码学对象之前，以及在已加载提供者下创建的所有密码学对象都已完成终结之后。
- 在已加载提供者下创建的任何密码学对象仍存活、正在使用或等待终结时，不要调用 `unloadProvider()`。待处理的终结器可能仍需要提供者库上下文来释放本地资源。

尽可能在 HiTLS4J、外部提供者及其提供者特定依赖之间使用一致的 openHiTLS 构建。混合针对不同 openHiTLS 树构建的共享库可能导致提供者加载或符号解析失败。

## 用法

### 注册提供者

```java
import java.security.Security;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 注册提供者
Security.addProvider(new HiTls4jProvider());
```

### 使用对称加密（SM4）

```java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 创建 128 位 SM4 密钥
byte[] keyBytes = new byte[16];
new java.security.SecureRandom().nextBytes(keyBytes);

SecretKeySpec key = new SecretKeySpec(keyBytes, "SM4");

// 使用 NoPadding 的 ECB 模式
Cipher cipher = Cipher.getInstance("SM4/ECB/NoPadding", HiTls4jProvider.PROVIDER_NAME);
cipher.init(Cipher.ENCRYPT_MODE, key);

// 使用 NoPadding 时，数据必须按块对齐（SM4 为 16 字节）
byte[] plaintext = new byte[32]; // 2 个块
new java.security.SecureRandom().nextBytes(plaintext);

byte[] ciphertext = cipher.doFinal(plaintext);

// 解密
cipher.init(Cipher.DECRYPT_MODE, key);
byte[] decrypted = cipher.doFinal(ciphertext);
```

### 使用对称加密（AES）

```java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 创建密钥和 IV
byte[] keyBytes = new byte[16]; // 128 位密钥
byte[] ivBytes = new byte[16];  // 16 字节 IV
// ... 使用安全随机数据初始化密钥和 IV

// 创建密钥规范
SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
IvParameterSpec iv = new IvParameterSpec(ivBytes);

// 创建并初始化密码器
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", HiTls4jProvider.PROVIDER_NAME);
cipher.init(Cipher.ENCRYPT_MODE, key, iv);

// 加密数据
byte[] plaintext = "Hello, world!".getBytes();
byte[] ciphertext = cipher.doFinal(plaintext);

// 解密数据
cipher.init(Cipher.DECRYPT_MODE, key, iv);
byte[] decrypted = cipher.doFinal(ciphertext);
```

### 使用消息摘要（SHA-256）

```java
import java.security.MessageDigest;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 创建消息摘要
MessageDigest md = MessageDigest.getInstance("SHA-256", HiTls4jProvider.PROVIDER_NAME);

// 计算哈希
byte[] data = "Hello, world!".getBytes();
byte[] hash = md.digest(data);
```

### 使用 HMAC

```java
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 创建密钥
byte[] keyBytes = new byte[32]; // 256 位密钥
// ... 使用安全随机数据初始化密钥
SecretKeySpec key = new SecretKeySpec(keyBytes, "HMACSHA256");

// 创建并初始化 HMAC
Mac mac = Mac.getInstance("HMACSHA256", HiTls4jProvider.PROVIDER_NAME);
mac.init(key);

// 计算 HMAC
byte[] data = "Hello, world!".getBytes();
byte[] hmac = mac.doFinal(data);
```

### 使用 PBKDF2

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
    // 使用 derivedKey。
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

### 使用 DRBG

```java
import java.security.SecureRandom;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 标准 JCA 名称会选择使用 SHA-256 的 Hash_DRBG。
SecureRandom random = SecureRandom.getInstance(
        "DRBG", HiTls4jProvider.PROVIDER_NAME);
byte[] nonce = new byte[32];
random.nextBytes(nonce);

// 提供者特定名称会选择显式的 openHiTLS DRBG 机制。
SecureRandom sm4Drbg = SecureRandom.getInstance(
        "CTR-DRBG-SM4", HiTls4jProvider.PROVIDER_NAME);
byte[] keyMaterial = sm4Drbg.generateSeed(32);
```

HiTLS4J 面向 Java 8，因此实现的是 Java 8 的 `SecureRandomSpi` 契约。支持后续 JCA 标准名称规范引入的标准 `DRBG` 服务名称，但 Java 9 的 `DrbgParameters` 重载不属于 Java 8 API。显式机制名称是 HiTLS4J 提供者的扩展。

### 使用 RSA 签名

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 生成密钥对
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(2048);
KeyPair keyPair = keyGen.generateKeyPair();

// 创建并初始化签名
Signature signature = Signature.getInstance("SHA256withRSA", HiTls4jProvider.PROVIDER_NAME);
signature.initSign(keyPair.getPrivate());

// 签名数据
byte[] data = "Hello, world!".getBytes();
signature.update(data);
byte[] signatureBytes = signature.sign();

// 验证签名
signature.initVerify(keyPair.getPublic());
signature.update(data);
boolean valid = signature.verify(signatureBytes);
```

### RSA 密钥编码和解码

RSA 密钥的导入和导出是 HiTLS4J 提供者契约的一部分。RSA 公钥支持 X.509 `SubjectPublicKeyInfo` 编码，RSA 私钥使用 PKCS#8 编码。编码后的 RSA 密钥可通过标准 JCE 密钥规范接受，例如 `X509EncodedKeySpec`、`PKCS8EncodedKeySpec`、
`RSAPublicKeySpec` 和 `RSAPrivateKeySpec`。

RSA 公钥 DER 操作和 RSA 私钥 PKCS#8 编码使用 openHiTLS 密钥编解码 API（`CRYPT_EAL_EncodeBuffKey` 和
`CRYPT_EAL_DecodeBuffKey`）。具有 `n`、`e` 和 `d` 但没有 CRT 参数的 RSA 私钥可进行 PKCS#8 编码和解码。从 `RSAPrivateKeySpec` 导入的仅含 `n` 和 `d` 的最小私钥会保持公钥指数未知；HiTLS4J 不会为这些密钥合成 65537，不会为其声明 PKCS#8 编码，并拒绝需要 `e` 的私钥操作。HiTLS4J 的 RSA 密钥解析或重新编码不需要厂商特定的 JDK 提供者（例如 `SunRsaSign`）。

### 使用 ECDSA 签名

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import org.openhitls.crypto.jce.provider.HiTls4jProvider;

// 生成密钥对
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ECDSA", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(new ECGenParameterSpec("secp256r1"));
KeyPair keyPair = keyGen.generateKeyPair();

// 创建并初始化签名
Signature signature = Signature.getInstance("SHA256withECDSA", HiTls4jProvider.PROVIDER_NAME);
signature.initSign(keyPair.getPrivate());

// 签名数据
byte[] data = "Hello, world!".getBytes();
signature.update(data);
byte[] signatureBytes = signature.sign();

// 验证签名
signature.initVerify(keyPair.getPublic());
signature.update(data);
boolean valid = signature.verify(signatureBytes);
```

### EC 密钥编码和解码

HiTLS4J 为兼容性注册了通用的 `EC` 密钥生成、密钥工厂和算法参数服务。它还注册了显式的 `ECDSA` 和
`SM2` 密钥对生成器及密钥工厂服务，供特定曲线族使用。EC 算法参数通过通用 `EC` 服务暴露。`ECDSA`
接受 `secp256r1`、`secp384r1` 和 `secp521r1`；`SM2` 接受 `sm2p256v1`；通用 `EC` 接受所有受支持的 EC 曲线。

EC 公钥可以通过 X.509 `SubjectPublicKeyInfo` 导入和导出，EC 私钥可以通过 PKCS#8 导入和导出。EC 密钥工厂会解析命名曲线 OID，并拒绝曲线族与所请求工厂不匹配的编码密钥，例如通过 `ECDSA` 工厂导入 SM2 密钥。

EC 算法参数可以作为 DER 命名曲线对象标识符导入和导出，支持 `secp256r1`、`secp384r1`、`secp521r1` 和 `sm2p256v1`。

ECDSA 签名实现接受标准 JDK EC 公钥和私钥对象。这样，当证书使用受支持的 ECDSA 曲线时，可以使用 HiTLS4J 签名来验证由 Java 默认 `CertificateFactory` 解析的证书。HiTLS4J 不实现自己的 X.509 `CertificateFactory`；请使用 JDK 的 `CertificateFactory` 解析证书。

### 使用 MLDSA

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import org.openhitls.crypto.jce.spec.MLDSAGenParameterSpec;
import org.openhitls.crypto.jce.HiTls4jProvider;
import static org.junit.jupiter.api.Assertions.assertTrue;

// 生成密钥对
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-DSA", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(new MLDSAGenParameterSpec("ML-DSA-44"), new SecureRandom());
KeyPair keyPair = keyGen.generateKeyPair();

// 签名数据
byte[] data = "Hello, world!".getBytes();
Signature signer = Signature.getInstance("SHA256withMLDSA", HiTls4jProvider.PROVIDER_NAME);
signer.initSign(keyPair.getPrivate());
signer.update(data);
byte[] signature = signer.sign();

// 验证签名
signer.initVerify(keyPair.getPublic());
signer.update(data);
boolean verified = signer.verify(signature);
```

### 使用 MLKEM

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

// 生成密钥对
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-KEM", HiTls4jProvider.PROVIDER_NAME);
keyGen.initialize(new MLKEMGenParameterSpec("ML-KEM-512"), new SecureRandom());
KeyPair keyPair = keyGen.generateKeyPair();

// 封装端
KeyAgreement kaSender = KeyAgreement.getInstance("ML-KEM", HiTls4jProvider.PROVIDER_NAME);
kaSender.init(keyPair.getPublic());
byte[] ciphertext = kaSender.doPhase(null, true).getEncoded();
byte[] senderSharedKey = kaSender.generateSecret();

// 解封装端
KeyAgreement kaReceiver = KeyAgreement.getInstance("ML-KEM", HiTls4jProvider.PROVIDER_NAME);
kaReceiver.init(keyPair.getPrivate());
kaReceiver.doPhase(new MLKEMCiphertextKey(ciphertext), true);
byte[] receiverSharedKey = kaReceiver.generateSecret();
```

### 使用 TLS（JSSE）

该提供者注册了 `SSLContext` 实现。密钥管理器和信任管理器是标准的，例如由 JDK 的 `KeyManagerFactory` 和 `TrustManagerFactory` 创建的那些。

客户端：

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
    // 交换应用数据
}
```

服务器：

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
        // 交换应用数据
    }
}
```

同一上下文可通过 `context.createSSLEngine(host, port)` 创建 `SSLEngine` 实例，其套接字工厂可交给其他 API，例如
`HttpsURLConnection.setSSLSocketFactory(context.getSocketFactory())`。协议、密码套件、服务器名称、SNI 匹配器和 ALPN 协议照常通过 `SSLParameters` 配置。

要使该实现成为 JVM 的默认 JSSE 实现，请将该提供者注册到 JDK 提供者之前：

```java
Security.insertProviderAt(new HiTls4jProvider(), 1);
SSLContext context = SSLContext.getDefault();
```

`Default` 上下文会读取 `javax.net.ssl.keyStore*` 系统属性，并使用默认的信任管理器工厂。

### 使用 DTLS（JSSE）

DTLS 通过 `SSLEngine` 使用；由应用移动数据报。

```java
SSLContext context = SSLContext.getInstance("DTLS", HiTls4jProvider.PROVIDER_NAME);
context.init(keyManagers, trustManagers, null);

SSLEngine engine = context.createSSLEngine(peerHost, peerPort);
engine.setUseClientMode(true);

SSLParameters parameters = engine.getSSLParameters();
parameters.setMaximumPacketSize(1200); // Java 9 或更高版本
engine.setSSLParameters(parameters);

ByteBuffer datagram = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
ByteBuffer plaintext = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
```

- 每次 `wrap` 调用最多生成一个数据报，每次 `unwrap` 调用接收一个数据报。
- Java 9 及以上版本可用 `SSLParameters.setMaximumPacketSize` 设置发出的 TLS 记录或 DTLS 数据报的目标大小，设为 0 恢复默认值。
  DTLS 默认 1472 字节，最小 208 字节。TLS 握手分片的明文上限最低可设为 512 字节。一次 TLS `wrap` 可输出多条记录。
- DTLS 握手默认启用重传。在 `NEED_UNWRAP` 状态下没有收到数据报时，调用 `wrap` 可在定时器到期后重发上一组握手消息。
  Java 9 及以上版本可在握手前通过 `SSLParameters.setEnableRetransmissions(false)` 关闭重传。
- 启用重传时，如果对端再次发送 Finished 请求重发 DTLS 1.2 握手的最后一组消息，即使本端握手已结束，`unwrap` 也会报告 `NEED_WRAP`。此时调用 `wrap` 并发送其产生的数据报。
- DTLS 服务器会将其 HelloVerifyRequest cookie 绑定到提供给它的对端地址。请使用 `createSSLEngine(peerHost, peerPort)` 创建服务器引擎，以便 cookie 携带该地址；未提供对端地址创建的引擎会产生不含地址信息的 cookie。

### 密钥交换组（JSSE）

连接的组可通过 `SSLParameters.setNamedGroups`（Java 20 或更高版本）设置，或通过系统属性 `jdk.tls.namedGroups` 为之后创建的每个引擎和套接字设置：

```java
SSLParameters parameters = engine.getSSLParameters();
parameters.setNamedGroups(new String[] {"SecP384r1MLKEM1024", "X25519MLKEM768", "x25519"});
engine.setSSLParameters(parameters);
```

```
java -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1 ...
```

| 组 | 使用于 | 默认启用 |
|--------|-----------|--------------------|
| `X25519MLKEM768` | TLS 1.3、DTLS 1.3 | 是，排第一 |
| `x25519`、`secp256r1`、`secp384r1`、`secp521r1` | 所有版本 | 是 |
| `curveSM2` | TLS 1.3 | 是 |
| `ffdhe2048`、`ffdhe3072`、`ffdhe4096`、`ffdhe6144`、`ffdhe8192` | TLS 1.3、DTLS 1.3 | 是 |
| `SecP256r1MLKEM768`、`SecP384r1MLKEM1024` | TLS 1.3、DTLS 1.3 | 否 |
| `brainpoolP256r1`、`brainpoolP384r1`、`brainpoolP512r1` | TLS 1.2、DTLS 1.2 | 否 |

- 在 Java 20 及以上版本，`getSupportedSSLParameters().getNamedGroups()` 列出当前构建对该协议族支持的组。
  `jdk.tls.disabledAlgorithms` 禁用的组仍保留在支持列表中，但会从
  `getSSLParameters().getNamedGroups()` 返回的启用列表中移除。
- 名称匹配不区分大小写。未知名称、另一协议族的名称以及重复项会被忽略。若列表最终不包含任何组，握手会在开始前失败。
- 系统属性在创建引擎、套接字或服务器套接字时读取，因此可在运行时更改。空值表示使用默认值。
- 客户端为其第一个组发送密钥共享。如果该组是混合组，它还会为其第一条椭圆曲线添加一个密钥共享，从而在与缺少混合组的服务器通信时节省一次往返。
- 服务器按照其列表中组的种类（混合、椭圆曲线、有限域）顺序处理：它选择与客户端共同拥有的第一种类型，即使这需要 HelloRetryRequest；在该类型内，它优先选择客户端已发送密钥共享的组。因此，只要客户端支持，排在经典组之前的混合组就会被选中。在剩余的组中，由服务器的顺序决定；如果设置了
  `SSLParameters.setUseCipherSuitesOrder(false)`，则由客户端的顺序决定。
- 在 (D)TLS 1.2 中，组就是 ECDHE 密码套件的曲线，客户端的列表还限制了服务器可以出示的 ECDSA 证书的曲线。DHE 和 RSA 密码套件不需要组。对于 (D)TLS 1.2，没有曲线的列表会排除 ECDHE 套件；对于 (D)TLS 1.3，没有组的列表会排除该版本；另一版本仍然可用。仅启用 (D)TLS 1.3 可强制使用列表中的组。

### JSSE 说明和限制

常规：

- TLS 在默认 openHiTLS 库上下文上运行。通过 `ProviderConfig.loadProvider(...)` 加载的提供者不会被协议栈使用。
- 密钥管理器返回的私钥以 PKCS#8 形式交给 openHiTLS，因此
  `PrivateKey.getEncoded()` 必须返回它。无法导出的密钥不受支持。测试覆盖了 RSA、EC 和 ML-DSA 密钥。
- 传递给 `SSLContext.init` 的 `SecureRandom` 会被忽略；openHiTLS 使用自己的 DRBG。
- 不暴露 TLCP、PSK 和 CCM_8 密码套件。
- 不支持重协商。
- 收到对端的 `close_notify` 后会自动应答。本地调用 `SSLSocket.shutdownOutput()` 后仍可接收对端数据。
- 没有对端 close_notify 的流结束默认按正常结束上报。将系统属性
  `com.sun.net.ssl.requireCloseNotify` 设为 `true` 后，改为抛出 `SSLProtocolException`。该属性在类加载时
  读取一次，仅对 `SSLSocket` 生效；`SSLEngine` 使用者通过 `closeInbound()` 自行判断。
- 安全属性 `jdk.tls.disabledAlgorithms` 过滤可启用的协议、命名组和密码套件。只有禁用的套件也会移出支持列表。
  同名的 `-D` 系统属性无效。规则可指定套件组成部分，如 `DHE`、`AES_128_CBC`、`SHA1`，
  也可用 `TLS_RSA_*`、`TLS_*_CBC_*` 等模式匹配套件。带通配符的模式必须以 `TLS_` 开头，否则首次使用时
  会抛出 `ExceptionInInitializerError`。TLS 1.2 的 `CBC_SHA` 套件同时检查记录 MAC 使用的 SHA-1
  和 PRF 使用的 SHA-256。
- 普通 `X509TrustManager` 接受证书链后，提供者再按该属性检查证书签名、公钥、命名曲线和密钥长度。
  若链尾证书是信任管理器列出的信任锚，则跳过该证书。禁用曲线时应单独列出曲线名，例如 `secp256r1`。
  `keySize` 支持 `<`、`<=`、`>`、`>=`、`==` 和 `!=`。
  `denyAfter YYYY-MM-DD` 从指定日期的 UTC 零时起生效。以 `&` 连接的密钥长度和日期条件必须全部满足，逗号分隔的规则独立生效。
  `include jdk.disabled.namedCurves` 只展开一层。未知条件关键字会导致首次初始化失败。
  `jdkCA`、`usage TLSServer` 和 `usage TLSClient` 属于证书路径约束，在此属性中不限制证书密钥。
  如需按客户端或服务端限制证书，请在 `jdk.certpath.disabledAlgorithms` 中配置。
- 该属性也按签名方案名、密钥算法、JCA 签名算法和关联曲线过滤签名方案。单独列出的名称同时限制握手签名和证书签名。
  可用 `usage HandshakeSignature` 或 `usage CertificateSignature` 限定签名用途。例如，
  `rsa_pkcs1_sha1 usage HandshakeSignature` 只限制握手签名。只有首个条件能指定签名用途，
  同一个 `usage` 不能混用签名用途和证书路径用途。
- 握手时，`SSLParameters.setAlgorithmConstraints` 会进一步限制当前连接的协议、套件、命名组和签名方案，
  保留原有配置列表。套件回调接收完整套件名。若要按 `AES` 等分量禁用套件，请使用 `jdk.tls.disabledAlgorithms`。
  提供者检查本地和对端证书，包括会话恢复时可取得的证书。证书公钥按密钥用途扩展检查，
  能取得签发者公钥时还会结合该公钥检查签名。临时 Diffie-Hellman 参数由原生协议栈控制。
  会话报告本地允许的证书签名算法。对端列表取自 ClientHello 或 CertificateRequest，对端未发送时返回空数组。
- 主机名校验把地址当作字面字节序列解析，不做任何名字解析：字符串形式不是字面量的 iPAddress 条目
  （例如恶意证书可能携带的名字约束 `a.b.c.d/m` 子网形式）会被拒绝，而不是交给解析器。IPv4 映射
  的 IPv6 字面量与证书中的 IPv4 条目相互匹配；通配符只覆盖最左侧的整个 label，且不覆盖 `co.uk`
  一类的多级公共后缀。后缀列表是 Public Suffix List 的尽力而为子集，且该限制施加于每一张证书，
  而非像 SunJSSE 那样只施加于链到公共 CA 的证书。
- 签名方案默认采用 openHiTLS 的列表。升级 openHiTLS 时，需核对 `HiTlsSignatureScheme` 中的名称、
  顺序和 JCA 签名算法映射。证书链检查会拒绝未匹配到允许算法的签名。`SSLParameters.setSignatureSchemes` 以及
  `jdk.tls.client.SignatureSchemes` 和 `jdk.tls.server.SignatureSchemes` 系统属性不会被评估。
- 不支持 `SSLSession.getPeerCertificateChain()`（已弃用的 `javax.security.cert` API）。
- 如果在 `init` 之前使用 `SSLContext`，会抛出 `IllegalStateException`。

后量子：

- 密钥交换：默认组以混合组 X25519MLKEM768 开头，客户端会为它和 x25519 发送密钥共享。该提供者的两个端点会在 TLS 1.3 和 DTLS 1.3 中就混合组达成一致，了解该组的对端也是如此。不支持该组的对端（例如 JDK 21 的 SunJSSE）会采用 x25519。openHiTLS 的其他混合组（SecP256r1MLKEM768、
  SecP384r1MLKEM1024）通过命名组启用，见上文。它们的密钥共享无法放入默认大小的单个 DTLS 数据报，因此 ClientHello 和 ServerHello 会分片发送。
- 证书：ML-DSA-44、ML-DSA-65 和 ML-DSA-87 密钥可用于 TLS 1.3 和 DTLS 1.3，用于服务器和客户端认证。(D)TLS 1.2 没有适用于它们的签名方案。密钥管理器会在经典类型之后被请求 `ML-DSA` 密钥类型。同时持有 ML-DSA 证书和 EC 或 RSA 证书的服务器，只会向提供 ML-DSA 签名方案的客户端出示 ML-DSA 证书。
- 密钥和证书路径检查来自运行时的 JCA。JDK 从 Java 24 开始提供 ML-DSA，一些较旧版本的更新版本也包含它（在 OpenJDK 21.0.13 和 17.0.21 中可见）。该提供者的 `ML-DSA` 密钥没有 PKCS#8 编码，不能用于 TLS。

会话恢复：

- 客户端仅向具有相同对端、服务器名称和端点标识算法的连接提供缓存会话，因为恢复的握手不会再次向信任管理器出示证书。
- 如果客户端的最高启用版本是 (D)TLS 1.2，openHiTLS 会从会话中获取恢复 ClientHello 的服务器名称，并且仅当服务器确认了该名称时才将其保留在会话中。因此，此类客户端只有在服务器确认了名称的情况下才会以该服务器名称恢复；否则会执行完整握手。
- 服务器会将要求客户端认证和不要求客户端认证时建立的会话分开保存。在另一设置下提供的会话不会被恢复：TLS 1.2 回退到完整握手，TLS 1.3 握手失败，客户端丢弃该会话。
- 通过票据恢复后，服务器会话仅包含客户端的叶子证书。
- 由票据承载的会话在线上没有标识符；此时 `SSLSession.getId()` 返回本地生成的标识符。
- 客户端和服务端先清除过期会话，容量不足时按握手完成顺序淘汰最早的一项。
  客户端同步更新会话 ID 和对端索引。服务端每次恢复前按当前超时检查会话。应用数据收发不改变 `SSLSession.getLastAccessedTime()`。
- (D)TLS 1.2 按会话 ID 恢复。(D)TLS 1.3 服务端按票据的 SHA-256 摘要查找原会话的本地证书链，由原生层验证票据。
  延长超时不会改变已签发票据的有效期。原会话过期、被淘汰或调用 `SSLSession.invalidate()` 后，对应票据无法再用于恢复。

服务器端：

- 当第一个 ClientHello 到达时，会在协议版本和密码套件尚不可知时就向密钥管理器请求证书（对于 DTLS，还在 cookie 交换之前）。每种密钥类型安装一个证书，由协议栈从中选择。
- 如果请求的服务器名称匹配某个 `SNIMatcher`，或者未设置匹配器，则该名称会被接受。仅当服务器未启用 (D)TLS 1.3 时，openHiTLS 才会将确认放入 (D)TLS 1.2 ServerHello。

互操作性：

- 测试针对 JDK 自带的提供者（JDK 8、17 和 21 的 SunJSSE）双向运行：使用引擎、套接字和 HTTPS 的 TLS 1.3 和 TLS 1.2，以及 DTLS 1.2。SunJSSE 没有 DTLS 1.3，Java 8 中完全没有 DTLS，因此测试套件仅在两个 openHiTLS 端点之间运行 DTLS 1.3。
- `HiTlsNssInteropTest` 在回环接口上通过 UDP 针对 NSS 运行 DTLS 1.3 和 DTLS 1.2，两个角色都使用此提供者：x25519、secp256r1 和 secp384r1，任一方向的 HelloRetryRequest，ECDSA 和 RSA 证书，客户端认证，TLS 1.3 的三个密码套件，KeyUpdate，以及丢失数据报的握手。NSS 与 openHiTLS 不共享代码，且支持 DTLS 1.3。该测试不在正常构建中运行：

  ```bash
  mvn test -Dtest=HiTlsNssInteropTest -Dhitls4j.test.nss=true
  ```

  环境变量 `HITLS4J_TEST_NSS=true` 具有相同效果。它需要 `python3`（其他解释器：`-Dhitls4j.test.python=...`）、NSS 库 `libnss3.so`、`libssl3.so` 和
  `libnspr4.so`，以及 NSS 工具 `certutil` 和 `pk12util`。这些用例是针对
  NSS 3.98 编写的。
- 在测试套件之外手动运行：在两个角色中针对 OpenSSL 3.0 运行 DTLS 1.2，也包括丢失数据报的情况；针对 Go 1.24 和 OpenSSL 3.5 使用 X25519MLKEM768 运行 TLS 1.3；针对
  OpenSSL 3.5 使用 SecP256r1MLKEM768、SecP384r1MLKEM1024 和 ffdhe 组运行 TLS 1.3，并使用 ML-DSA
  证书。NSS 3.98 既没有混合组也没有 ML-DSA，OpenSSL 3.5 没有 DTLS 1.3，因此在 DTLS 1.3 中，混合组和 ML-DSA 仅在 openHiTLS 端点之间进行了测试。
- 与其他实现进行 DTLS 1.2 互通时，需要对 openHiTLS（见提交
  0ca993d）在线上发送或遗漏的内容做三处修正。提供者在协议栈之外进行这些修正，且当协议栈自行处理时，每项修正都会让位：
  - 当库使用 DTLCP 构建时，为所有 DTLS 版本设置的 openHiTLS 服务器会在 DTLCP 版本 0x0101 下发送其 HelloVerifyRequest。OpenSSL 会丢弃这样的记录，NSS
    会拒绝它，因此提供者按照 RFC 6347 第 4.2.1 节的要求，将 DTLS 1.0 放入这些记录。
  - 同时启用了 DTLS 1.3 的服务器不会应答 DTLS 1.2 客户端在丢失 HelloVerifyRequest 后再次发送的 ClientHello。提供者会再次发送
    HelloVerifyRequest。
  - 发送 DTLS 1.2 握手最后一个 flight 的一方（服务器，或恢复会话的客户端）仅在其上一个 flight 之后约一秒内应答对端重复的 Finished。像 OpenSSL 那样等待一秒再重发任何内容的对端，将永远无法完成最后一个 flight 丢失的握手。提供者会保留该 flight 并再次发送；参见“使用 DTLS”下关于 `NEED_WRAP` 的说明。
- 如果在处理服务器的第一个 flight 期间（例如服务器证书被拒绝时）触发告警，openHiTLS 上的 TLS 1.3 客户端会以未加密方式发送该告警。服务器端的另一实现可能会报告解密错误，而不是该告警。
- 使用默认组时，openHiTLS 上的 TLS 1.3 客户端会为 X25519MLKEM768 和
  x25519 发送密钥共享。Java 8 的 SunJSSE 没有这两个组，会请求第二个 ClientHello，并且之后不会恢复会话。对此类服务器，每个 TLS 1.3 连接都是完整握手；TLS 1.2 会话会被恢复。

## 支持的算法

### 密码算法

- `AES`（模式：ECB、CBC、CTR、GCM）
- `SM4`（模式：ECB、CBC、CTR、GCM、CFB、OFB、XTS）
- `RSA`
- `SM2`

### 消息摘要算法

- `SHA-1`
- `SHA-224`、`SHA-256`、`SHA-384`、`SHA-512`
- `SHA3-224`、`SHA3-256`、`SHA3-384`、`SHA3-512`
- `SM3`

### MAC 算法

- `HMACSHA1`
- `HMACSHA224`、`HMACSHA256`、`HMACSHA384`、`HMACSHA512`
- `HMACSHA3-224`、`HMACSHA3-256`、`HMACSHA3-384`、`HMACSHA3-512`
- `HMACSM3`

### 基于密码的密钥派生算法

- `PBKDF2WithHmacSHA1`
- `PBKDF2WithHmacSHA224`、`PBKDF2WithHmacSHA256`、`PBKDF2WithHmacSHA384`、`PBKDF2WithHmacSHA512`
- `PBKDF2WithHmacSHA3-224`、`PBKDF2WithHmacSHA3-256`、`PBKDF2WithHmacSHA3-384`、`PBKDF2WithHmacSHA3-512`

### 安全随机算法

- `DRBG`（使用 SHA-256 的 Hash_DRBG）
- `HASH-DRBG-SHA-1`、`HASH-DRBG-SHA-224`、`HASH-DRBG-SHA-256`、`HASH-DRBG-SHA-384`、`HASH-DRBG-SHA-512`
- `HASH-DRBG-SM3`
- `CTR-DRBG-AES-128`、`CTR-DRBG-AES-192`、`CTR-DRBG-AES-256`（启用派生函数）
- `CTR-DRBG-SM4`（启用派生函数）

### 签名算法

- `SHA1withRSA`、`SHA224withRSA`、`SHA256withRSA`、`SHA384withRSA`、`SHA512withRSA`、`SM3withRSA`
- RSA 别名：`SHA1withRSAEncryption`、`SHA224withRSAEncryption`、`SHA256withRSAEncryption`、`SHA384withRSAEncryption`、`SHA512withRSAEncryption`
- RSA OID 别名：`1.2.840.113549.1.1.5`、`1.2.840.113549.1.1.14`、`1.2.840.113549.1.1.11`、`1.2.840.113549.1.1.12`、`1.2.840.113549.1.1.13`
- `SHA224withRSA/PSS`、`SHA256withRSA/PSS`、`SHA384withRSA/PSS`、`SHA512withRSA/PSS`
- 不支持 `SM3withRSA/PSS`，因为原生 RSA-PSS 参数路径会拒绝 SM3。
- `SHA256withECDSA`、`SHA384withECDSA`、`SHA512withECDSA`
- `SM3withSM2`

### 密钥生成算法

- `RSA`
- `DSA`
- `EC`（通用，曲线：secp256r1、secp384r1、secp521r1、sm2p256v1）
- `ECDSA`（曲线：secp256r1、secp384r1、secp521r1）
- `SM2`（曲线：sm2p256v1）
- `AES`
- `SM4`

### PQC 算法

- `ML-KEM-512`、`ML-KEM-768`、`ML-KEM-1024`
- `ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87`
- `SLH-DSA-SHA2-128s`、`SLH-DSA-SHA2-128f`、`SLH-DSA-SHA2-192s`、`SLH-DSA-SHA2-192f`、`SLH-DSA-SHA2-256s`、`SLH-DSA-SHA2-256f`
- `SLH-DSA-SHAKE-128s`、`SLH-DSA-SHAKE-128f`、`SLH-DSA-SHAKE-192s`、`SLH-DSA-SHAKE-192f`、`SLH-DSA-SHAKE-256s`、`SLH-DSA-SHAKE-256f`
- `FrodoKEM-640-SHAKE`、`FrodoKEM-640-AES`、`FrodoKEM-976-SHAKE`、`FrodoKEM-976-AES`、`FrodoKEM-1344-SHAKE`、`FrodoKEM-1344-AES`
- `McEliece-6688128`、`McEliece-6688128f`、`McEliece-6688128pc`、`McEliece-6688128pcf`
- `McEliece-6960119`、`McEliece-6960119f`、`McEliece-6960119pc`、`McEliece-6960119pcf`
- `McEliece-8192128`、`McEliece-8192128f`、`McEliece-8192128pc`、`McEliece-8192128pcf`

### SSLContext 算法

- `TLS`、`TLSv1.3`、`Default`：启用 TLSv1.3 和 TLSv1.2
- `TLSv1.2`：启用 TLSv1.2；可通过 `setEnabledProtocols` 添加 TLSv1.3
- `DTLS`、`DTLSv1.3`：启用 DTLSv1.3 和 DTLSv1.2
- `DTLSv1.2`：启用 DTLSv1.2；可通过 `setEnabledProtocols` 添加 DTLSv1.3

### TLS 密码套件

名称是标准 JSSE 名称。仅当已加载的 openHiTLS 构建提供某个套件时，该套件才会被列为支持。

默认启用：

- TLS 1.3 和 DTLS 1.3：`TLS_AES_256_GCM_SHA384`、`TLS_AES_128_GCM_SHA256`、`TLS_CHACHA20_POLY1305_SHA256`
- TLS 1.2 和 DTLS 1.2：`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`、`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`、`TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`、`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`、`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`、`TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`、`TLS_DHE_RSA_WITH_AES_256_GCM_SHA384`、`TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`、`TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256`

支持，但需通过 `setEnabledCipherSuites` 启用：

- `TLS_AES_128_CCM_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_256_CCM`、`TLS_ECDHE_ECDSA_WITH_AES_128_CCM`、`TLS_DHE_RSA_WITH_AES_256_CCM`、`TLS_DHE_RSA_WITH_AES_128_CCM`
- `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384`、`TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256`、`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384`、`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256`、`TLS_DHE_RSA_WITH_AES_256_CBC_SHA256`、`TLS_DHE_RSA_WITH_AES_128_CBC_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA`、`TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`、`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`、`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`、`TLS_DHE_RSA_WITH_AES_256_CBC_SHA`、`TLS_DHE_RSA_WITH_AES_128_CBC_SHA`
- `TLS_RSA_WITH_AES_256_GCM_SHA384`、`TLS_RSA_WITH_AES_128_GCM_SHA256`、`TLS_RSA_WITH_AES_256_CCM`、`TLS_RSA_WITH_AES_128_CCM`、`TLS_RSA_WITH_AES_256_CBC_SHA256`、`TLS_RSA_WITH_AES_128_CBC_SHA256`、`TLS_RSA_WITH_AES_256_CBC_SHA`、`TLS_RSA_WITH_AES_128_CBC_SHA`

运行中 JDK 的 `jdk.tls.disabledAlgorithms` 会从上表移除禁用的套件。JDK 11、17、21 的近期更新（11.0.33、17.0.21、
21.0.13 及之后）在该属性中带有 `TLS_RSA_*`，因此上面的 `TLS_RSA_WITH_*` 套件在这些 JDK 上
不可用。显式设置支持列表之外的任一套件会抛出 `IllegalArgumentException`，原启用列表保持不变。

## 许可证

本项目按仓库中包含的许可证条款授权。

## 致谢

- 本项目基于 openHiTLS 密码学库
- 感谢所有为本项目开发提供帮助的贡献者
