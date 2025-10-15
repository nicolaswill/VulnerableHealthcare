# Cryptographic Vulnerabilities Documentation

This document provides detailed analysis of the intentional security vulnerabilities present in the Healthcare Management System.

## Table of Contents
1. [IV Reuse via Deterministic Generation](#1-iv-reuse-via-deterministic-generation)
2. [MAC-then-Encrypt (Wrong Order)](#2-mac-then-encrypt-wrong-order)
3. [Weak Hashing Algorithms](#3-weak-hashing-algorithms)
4. [Predictable Key Derivation](#4-predictable-key-derivation)
5. [Context-Dependent IV Reuse](#5-context-dependent-iv-reuse)
6. [Non-PQC Ready Algorithms](#6-non-pqc-ready-algorithms)

---

## 1. IV Reuse via Deterministic Generation

### Location
**File:** `src/main/java/com/healthcare/crypto/EncryptionService.java`
**Lines:** 48-59 (method `getOrCreateIV`)

### Vulnerable Code
```java
private byte[] getOrCreateIV(String contextId) {
    return ivCache.computeIfAbsent(contextId, k -> {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("MD5");
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("MD5 not available", e);
        }
        byte[] hash = digest.digest(contextId.getBytes(StandardCharsets.UTF_8));
        return Arrays.copyOf(hash, IV_SIZE);
    });
}
```

### Vulnerability Description
The initialization vector (IV) is derived deterministically from the context ID using MD5 hashing and then cached. This means:
- Same context ID always produces the same IV
- IVs are reused across multiple encryption operations
- The IV becomes predictable if the context ID is known

### Security Impact
- **Severity:** Critical
- **CWE:** CWE-329 (Generation of Predictable IV with CBC Mode)
- **CVE Reference:** Similar to CVE-2013-1443

When using CBC mode with a reused IV:
1. Identical plaintext blocks encrypted with the same key and IV produce identical ciphertext
2. An attacker can detect patterns in encrypted data
3. Two-time pad attacks become possible
4. Chosen-plaintext attacks can recover portions of the key

### Attack Scenario
```java
// Attacker encrypts known plaintexts with same contextId
String context = "patient-123";
String plaintext1 = "Known medical condition A";
String plaintext2 = "Known medical condition B";

String encrypted1 = encryptionService.encryptData(plaintext1, context);
String encrypted2 = encryptionService.encryptData(plaintext2, context);

// Both use the same IV, allowing pattern analysis
// XOR of ciphertexts reveals XOR of plaintexts
```

### Remediation
See secure implementation in `SecureEncryptionService.java` lines 89-93:

```java
private byte[] generateIV() {
    byte[] iv = new byte[GCM_IV_SIZE];
    secureRandom.nextBytes(iv);
    return iv;
}
```

**Key improvements:**
- Generate cryptographically random IV for each encryption operation
- Use `SecureRandom` instead of deterministic hash
- Consider using GCM mode which provides authenticated encryption
- Never cache or reuse IVs

---

## 2. MAC-then-Encrypt (Wrong Order)

### Location
**File:** `src/main/java/com/healthcare/crypto/EncryptionService.java`
**Lines:** 33-46 (method `encryptData`)

### Vulnerable Code
```java
public String encryptData(String data, String contextId) throws Exception {
    byte[] iv = getOrCreateIV(contextId);
    
    Cipher cipher = Cipher.getInstance(CIPHER_MODE);
    IvParameterSpec ivSpec = new IvParameterSpec(iv);
    cipher.init(Cipher.ENCRYPT_MODE, masterKey, ivSpec);
    
    byte[] plaintext = data.getBytes(StandardCharsets.UTF_8);
    byte[] ciphertext = cipher.doFinal(plaintext);
    
    // MAC is computed AFTER encryption (wrong order!)
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(masterKey);
    byte[] macValue = mac.doFinal(ciphertext);
    
    // IV + Ciphertext + MAC
    ByteBuffer buffer = ByteBuffer.allocate(IV_SIZE + ciphertext.length + macValue.length);
    buffer.put(iv);
    buffer.put(ciphertext);
    buffer.put(macValue);
    
    return Base64.getEncoder().encodeToString(buffer.array());
}
```

### Vulnerability Description
The code performs MAC-then-Encrypt instead of Encrypt-then-MAC:
1. Data is encrypted first
2. MAC is computed over the ciphertext
3. Verification happens during decryption

This allows padding oracle attacks and other chosen-ciphertext attacks.

### Security Impact
- **Severity:** High
- **CWE:** CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **CVE Reference:** Similar to CVE-2014-3566 (POODLE)

Problems with MAC-then-Encrypt:
1. MAC doesn't protect integrity until after decryption
2. Attacker can modify ciphertext and observe decryption errors
3. Padding oracle attacks can recover plaintext
4. Timing attacks possible through error messages

### Attack Scenario
```java
// Attacker intercepts encrypted data
String intercepted = encryptedData;
byte[] combined = Base64.getDecoder().decode(intercepted);

// Modify ciphertext bytes
combined[IV_SIZE + 10] ^= 0x01; // Flip one bit

// Try to decrypt - system checks MAC after decryption
// Error messages or timing differences reveal information about plaintext
try {
    encryptionService.decryptData(Base64.getEncoder().encodeToString(combined));
} catch (Exception e) {
    // Analyze error type and timing
}
```

### Remediation
Use Encrypt-then-MAC or authenticated encryption (GCM). See `SecureEncryptionService.java`:

```java
// GCM mode provides authenticated encryption (AEAD)
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, iv);
cipher.init(Cipher.ENCRYPT_MODE, masterKey, gcmSpec);

byte[] ciphertext = cipher.doFinal(plaintext); // Includes authentication tag
```

**Key improvements:**
- Use AES-GCM mode for authenticated encryption
- Authentication is built into the encryption process
- Integrity is verified before decryption
- Resistant to padding oracle attacks

---

## 3. Weak Hashing Algorithms

### Location
**File:** `src/main/java/com/healthcare/crypto/HashingService.java`

**MD5 Usage (Line 43):**
```java
public String hashSensitiveData(String data) throws NoSuchAlgorithmException {
    MessageDigest digest = MessageDigest.getInstance("MD5");
    byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
    return bytesToHex(hash);
}
```

**SHA-1 Usage (Line 49):**
```java
public String createRecordDigest(String recordId, String patientId, String content) 
        throws NoSuchAlgorithmException {
    MessageDigest digest = MessageDigest.getInstance("SHA-1");
    String combined = recordId + patientId + content;
    byte[] hash = digest.digest(combined.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(hash);
}
```

### Vulnerability Description
MD5 and SHA-1 are cryptographically broken:

**MD5 Weaknesses:**
- Collision attacks are practical (2^21 operations)
- Pre-image attacks significantly faster than brute force
- Not suitable for any security-critical application
- Rainbow tables exist for common inputs

**SHA-1 Weaknesses:**
- Collision attacks demonstrated in 2017 (SHAttered)
- Requires only ~2^63 operations (feasible with modern hardware)
- Many organizations have deprecated SHA-1
- Not quantum-resistant

### Security Impact
- **Severity:** High
- **CWE:** CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **CVE References:** CVE-2019-6495 (MD5), CVE-2020-10735 (SHA-1)

Consequences:
1. Attackers can find hash collisions
2. Data integrity verification is unreliable
3. Search hashes can be reversed using rainbow tables
4. Digital signatures based on these hashes are forgeable

### Attack Scenario

**MD5 Collision Attack:**
```java
// Attacker creates two different medical records with same MD5 hash
String legitimateRecord = "Patient shows normal vital signs...";
String maliciousRecord = "Patient shows critical condition...";

// Using MD5 collision techniques, attacker can make both hash to same value
String hash1 = hashingService.hashSensitiveData(legitimateRecord);
String hash2 = hashingService.hashSensitiveData(maliciousRecord);

// If hash1 == hash2, system treats records as identical
// Integrity check passes even though content is different
```

**Rainbow Table Attack:**
```java
// Common SSN hashed with MD5
String ssnHash = hashingService.hashSensitiveData("123-45-6789");
// "123-45-6789" -> "7fc5c39e07a0d881b6da8b57c0a6b" (MD5)

// Attacker uses rainbow table to reverse:
// "7fc5c39e07a0d881b6da8b57c0a6b" -> "123-45-6789"
```

### Remediation
Use SHA-256 or SHA-3. See `SecureHashingService.java` lines 59-63:

```java
public String hashSensitiveData(String data) throws NoSuchAlgorithmException {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
    return bytesToHex(hash);
}
```

**Key improvements:**
- Use SHA-256 or SHA-3 for general hashing
- Use PBKDF2, bcrypt, or Argon2 for password hashing
- Consider adding salt even for non-password data
- Use HMAC for message authentication

---

## 4. Predictable Key Derivation

### Location
**File:** `src/main/java/com/healthcare/crypto/EncryptionService.java`
**Lines:** 28-32 (method `deriveKey`)

### Vulnerable Code
```java
private SecretKey deriveKey(String password) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    byte[] hash = digest.digest(password.getBytes(StandardCharsets.UTF_8));
    return new SecretKeySpec(hash, ALGORITHM);
}
```

### Vulnerability Description
The key derivation function has multiple weaknesses:
1. Uses simple SHA-256 hash instead of PBKDF2/Argon2
2. No salt means same password always produces same key
3. No iteration count makes brute-force attacks fast
4. Vulnerable to rainbow table attacks
5. Not memory-hard (vulnerable to GPU/ASIC attacks)

### Security Impact
- **Severity:** High
- **CWE:** CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **CVE Reference:** Similar to CVE-2013-2256

Consequences:
1. Fast password cracking (billions of attempts per second)
2. Rainbow tables can pre-compute common passwords
3. GPU-accelerated attacks are highly effective
4. Parallel attacks scale linearly
5. No protection against offline attacks

### Attack Scenario
```java
// Attacker obtains encrypted data
String encrypted = capturedEncryptedData;

// Attacker knows the encryption uses simple SHA-256(password) as key
// Can test billions of passwords per second

String[] commonPasswords = loadPasswordDictionary(); // Millions of entries

for (String testPassword : commonPasswords) {
    try {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] testKey = digest.digest(testPassword.getBytes());
        
        // Try to decrypt with this key
        SecretKey key = new SecretKeySpec(testKey, "AES");
        // ... attempt decryption ...
        
        // Modern GPU can test 100+ billion SHA-256 hashes per second
    } catch (Exception e) {
        continue;
    }
}
```

### Remediation
Use PBKDF2 with proper parameters. See `SecureEncryptionService.java` lines 34-40:

```java
private SecretKey deriveKeyPBKDF2(String password, byte[] salt) 
        throws NoSuchAlgorithmException, InvalidKeySpecException {
    SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_SIZE);
    SecretKey tmp = factory.generateSecret(spec);
    return new SecretKeySpec(tmp.getEncoded(), ALGORITHM);
}
```

**Key improvements:**
- Use PBKDF2 with at least 100,000 iterations
- Generate unique cryptographic salt for each key
- Store salt alongside encrypted data
- Consider Argon2 for even better security
- Use 256-bit key length for quantum resistance

---

## 5. Context-Dependent IV Reuse

### Location
**File:** `src/main/java/com/healthcare/crypto/DataProtectionService.java`
**Lines:** 115-131 (method `protectWithStaticIV` and `deriveIVFromContext`)

### Vulnerable Code
```java
public String protectWithStaticIV(String plaintext, String contextId) throws Exception {
    byte[] iv = deriveIVFromContext(contextId);
    
    Cipher cipher = Cipher.getInstance(CIPHER_MODE);
    IvParameterSpec ivSpec = new IvParameterSpec(iv);
    cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, ivSpec);
    
    byte[] data = plaintext.getBytes(StandardCharsets.UTF_8);
    byte[] encrypted = cipher.doFinal(data);
    
    ByteBuffer buffer = ByteBuffer.allocate(IV_SIZE + encrypted.length);
    buffer.put(iv);
    buffer.put(encrypted);
    
    return Base64.getEncoder().encodeToString(buffer.array());
}

private byte[] deriveIVFromContext(String contextId) throws NoSuchAlgorithmException {
    java.security.MessageDigest digest = java.security.MessageDigest.getInstance("MD5");
    return digest.digest(contextId.getBytes(StandardCharsets.UTF_8));
}
```

### Vulnerability Description
This is a complex, interprocedural vulnerability where:
1. IV is deterministically derived from context using MD5
2. Same context always produces same IV
3. Method name `protectWithStaticIV` doesn't clearly indicate the security risk
4. Used in `MedicalRecordService.encryptSensitiveField()` for field-level encryption
5. Multiple fields in the same record may use the same context

### Security Impact
- **Severity:** Critical
- **CWE:** CWE-329 (Generation of Predictable IV with CBC Mode)
- **OWASP:** A02:2021 - Cryptographic Failures

This allows sophisticated attacks:
1. Cross-record pattern analysis
2. Known-plaintext attacks on field values
3. Statistical analysis of encrypted fields
4. Correlation attacks across patient records

### Attack Scenario
```java
// Multiple patients with same diagnosis field encrypted with same context
MedicalRecordService recordService = new MedicalRecordService(protectionService);

// Attacker observes that many records use "record-type:diagnosis" as contextId
String context = "diagnosis-field";

// Same diagnosis across patients produces identifiable patterns
String encrypted1 = recordService.encryptSensitiveField("Type 2 Diabetes", context);
String encrypted2 = recordService.encryptSensitiveField("Type 2 Diabetes", context);
String encrypted3 = recordService.encryptSensitiveField("Hypertension", context);

// encrypted1 and encrypted2 share common ciphertext blocks
// Attacker can identify patients with same diagnosis without decryption
// Statistical analysis reveals most common diagnoses
```

### Data Flow Analysis
```
MedicalRecordService.encryptSensitiveField(field, contextId)
    ↓
DataProtectionService.protectWithStaticIV(field, contextId)
    ↓
deriveIVFromContext(contextId) → MD5(contextId)
    ↓
Same contextId = Same IV = Pattern Leakage
```

### Remediation
Always generate random IVs. See `SecureDataProtectionService.java` lines 72-86:

```java
public String protectWithContext(String plaintext, String contextId) throws Exception {
    // Generate unique salt for this context
    byte[] contextSalt = generateSalt();
    SecretKey contextKey = deriveKeyPBKDF2(contextId, contextSalt);
    
    // Generate random IV (NOT derived from context)
    byte[] iv = generateIV();
    byte[] data = plaintext.getBytes(StandardCharsets.UTF_8);
    
    // Use GCM mode for authenticated encryption
    Cipher cipher = Cipher.getInstance(CIPHER_MODE);
    GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, iv);
    cipher.init(Cipher.ENCRYPT_MODE, contextKey, gcmSpec);
    
    byte[] ciphertext = cipher.doFinal(data);
    
    // Store salt + IV + ciphertext
    ByteBuffer buffer = ByteBuffer.allocate(SALT_LENGTH + GCM_IV_SIZE + ciphertext.length);
    buffer.put(contextSalt);
    buffer.put(iv);
    buffer.put(ciphertext);
    
    return Base64.getEncoder().encodeToString(buffer.array());
}
```

**Key improvements:**
- Generate cryptographically random IV for every encryption
- Use context for key derivation, not IV derivation
- Use unique salt per context
- Implement authenticated encryption (GCM)
- Store salt and IV with ciphertext

---

## 6. Non-PQC Ready Algorithms

### Location
All cryptographic service classes in `com.healthcare.crypto` package

### Vulnerable Components

**Symmetric Encryption:**
- AES-256 in CBC mode
- While quantum-resistant for key strength, mode is outdated

**Key Derivation:**
- PBKDF2-HMAC-SHA256
- Not quantum-resistant

**Digital Signatures:**
- None implemented (system vulnerable to forgery)

**Key Exchange:**
- None implemented (vulnerable to MITM)

### Vulnerability Description
Post-Quantum Cryptography (PQC) readiness is critical for long-term data protection:

1. **Harvest Now, Decrypt Later (HNDL) Attacks:**
   - Adversaries store encrypted data today
   - Wait for quantum computers to become available
   - Decrypt all historical data retroactively

2. **Current Algorithms Vulnerable to Quantum:**
   - RSA broken by Shor's algorithm
   - ECC broken by Shor's algorithm
   - Traditional DH key exchange compromised

3. **Timeline Considerations:**
   - Medical records must remain confidential for 50+ years
   - Quantum computers expected within 10-20 years
   - Data encrypted today is already at risk

### Security Impact
- **Severity:** Medium (but increasing)
- **CWE:** CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **NIST PQC:** Non-compliant with NIST PQC standards

### Attack Scenario
```
Timeline Attack:
─────────────────────────────────────────────────────────────
2024: Healthcare system encrypts patient records with AES-CBC
      Attacker harvests all encrypted traffic and databases
      
2025: Attacker stores captured data in cold storage
      Continues monitoring and collecting encrypted data
      
2030: Quantum computers reach 4000+ logical qubits
      Capable of breaking 2048-bit RSA
      
2035: Large-scale quantum computers available
      Attacker decrypts all harvested healthcare data
      Patient privacy compromised retroactively
      HIPAA violations for decades of medical records
```

### Remediation Path

**Short-term (Hybrid Approach):**
```java
// Combine classical and PQC algorithms
public class HybridEncryptionService {
    // Use both AES-256-GCM (quantum-resistant) 
    // AND post-quantum KEM (Key Encapsulation Mechanism)
    
    private final Cipher classicalCipher;
    private final KyberKEM pqcKEM; // Example: Kyber (NIST PQC)
    
    public byte[] encryptHybrid(byte[] data, PublicKey classicalKey, byte[] pqcKey) {
        // 1. Encrypt with AES-GCM
        byte[] classicalCiphertext = encryptWithAES_GCM(data);
        
        // 2. Encapsulate symmetric key using PQC KEM
        byte[] encapsulatedKey = pqcKEM.encapsulate(classicalKey, pqcKey);
        
        // 3. Combine both for defense-in-depth
        return combine(classicalCiphertext, encapsulatedKey);
    }
}
```

**Long-term (Full PQC Migration):**

1. **Key Encapsulation:** Implement NIST-selected algorithms
   - Kyber (ML-KEM) for key encapsulation
   - Replace all RSA/ECC key exchange

2. **Digital Signatures:** Add quantum-resistant signatures
   - Dilithium (ML-DSA) for signatures
   - Falcon for compact signatures
   - SPHINCS+ for stateless hash-based signatures

3. **Symmetric Encryption:** Increase key sizes
   - AES-256 (already quantum-resistant)
   - Consider AES-256-GCM-SIV for additional robustness

4. **Hashing:** Use quantum-resistant hash functions
   - SHA-3 with 256+ bit output
   - Consider SHA-3-512 for critical applications

**Implementation Roadmap:**

```
Phase 1 (Now): Inventory & Assessment
├── Identify all cryptographic usage
├── Classify data sensitivity
└── Determine protection timelines

Phase 2 (2024-2025): Hybrid Deployment
├── Implement classical + PQC hybrid encryption
├── Deploy for most sensitive data first
└── Maintain backward compatibility

Phase 3 (2026-2027): Full PQC Migration
├── Transition all systems to PQC-only
├── Re-encrypt historical data with PQC
└── Decommission classical-only systems

Phase 4 (2028+): Ongoing Monitoring
├── Track quantum computing advances
├── Update to stronger PQC algorithms as needed
└── Maintain cryptographic agility
```

**Recommended PQC Libraries:**
- **Bouncy Castle PQC:** Java implementation of NIST PQC algorithms
- **liboqs-java:** Open Quantum Safe Java wrapper
- **Amazon Corretto Crypto Provider:** AWS's PQC implementation

**Example with Bouncy Castle:**
```java
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;

public class PQCEncryptionService {
    static {
        Security.addProvider(new BouncyCastlePQCProvider());
    }
    
    public KeyPair generateKyberKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("Kyber", "BCPQC");
        keyGen.initialize(KyberParameterSpec.kyber768); // NIST Level 3
        return keyGen.generateKeyPair();
    }
    
    public byte[] encapsulate(PublicKey publicKey) throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("Kyber", "BCPQC");
        keyGen.init(new KEMGenerateSpec(publicKey, "AES"), new SecureRandom());
        SecretKeyWithEncapsulation secKeyWithEnc = 
            (SecretKeyWithEncapsulation) keyGen.generateKey();
        
        // Returns encapsulated key for transmission
        return secKeyWithEnc.getEncapsulation();
    }
}
```

---

## General Recommendations

### For Security Professionals

1. **Testing Tools:**
   - Use Burp Suite to intercept encrypted data
   - Analyze patterns with CyberChef
   - Test IV reuse with custom scripts
   - Perform timing attacks on MAC verification

2. **Exploitation Techniques:**
   - Capture encrypted data for offline analysis
   - Test for padding oracle vulnerabilities
   - Attempt bit-flipping attacks on CBC mode
   - Analyze repeated ciphertext blocks

3. **Documentation:**
   - Document all findings with CVE references
   - Create proof-of-concept exploits
   - Provide risk assessment reports
   - Include remediation timelines

### For Developers

1. **Secure Coding Practices:**
   - Always use authenticated encryption (GCM, ChaCha20-Poly1305)
   - Generate cryptographically random IVs
   - Use PBKDF2/Argon2 for key derivation
   - Implement proper key management

2. **Code Review Checklist:**
   - ✅ IVs generated with SecureRandom
   - ✅ No IV/nonce reuse
   - ✅ Authenticated encryption used
   - ✅ Strong key derivation (PBKDF2 100k+ iterations)
   - ✅ SHA-256 or better for hashing
   - ✅ Proper error handling (no information leakage)

3. **Testing:**
   - Unit tests for cryptographic operations
   - Integration tests for full workflows
   - Negative tests for attack scenarios
   - Performance tests for DoS resistance

### Migration from Vulnerable to Secure

```java
// BEFORE (Vulnerable)
EncryptionService vulnService = new EncryptionService(password);
String encrypted = vulnService.encryptData(data, contextId);

// AFTER (Secure)
SecureEncryptionService secureService = new SecureEncryptionService(password);
String encrypted = secureService.encryptData(data);
```

### Additional Resources

- **NIST Cryptographic Standards:** https://csrc.nist.gov/
- **OWASP Cryptographic Storage Cheat Sheet:** https://cheatsheetseries.owasp.org/
- **NIST Post-Quantum Cryptography:** https://csrc.nist.gov/projects/post-quantum-cryptography
- **Bouncy Castle PQC:** https://www.bouncycastle.org/java.html

---

## Disclaimer

This software is intentionally vulnerable and designed for educational purposes only. The vulnerabilities documented here are based on real-world cryptographic failures and should be studied in controlled environments only.

Never deploy this system or any system with these vulnerabilities in production environments handling real sensitive data.
