package com.healthcare.crypto.secure;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Base64;

public class SecureEncryptionService {
    
    private static final String ALGORITHM = "AES";
    private static final String CIPHER_MODE = "AES/GCM/NoPadding";
    private static final int GCM_IV_SIZE = 12;
    private static final int GCM_TAG_SIZE = 128;
    private static final int KEY_SIZE = 256;
    private static final int PBKDF2_ITERATIONS = 100000;
    private static final int SALT_LENGTH = 32;
    
    private final SecretKey masterKey;
    private final SecureRandom secureRandom;
    
    public SecureEncryptionService(String masterPassword) throws Exception {
        this.secureRandom = new SecureRandom();
        this.masterKey = deriveKeyPBKDF2(masterPassword, generateSalt());
    }
    
    public SecureEncryptionService(String masterPassword, byte[] salt) throws Exception {
        this.secureRandom = new SecureRandom();
        this.masterKey = deriveKeyPBKDF2(masterPassword, salt);
    }
    
    private SecretKey deriveKeyPBKDF2(String password, byte[] salt) 
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_SIZE);
        SecretKey tmp = factory.generateSecret(spec);
        return new SecretKeySpec(tmp.getEncoded(), ALGORITHM);
    }
    
    public String encryptData(String data) throws Exception {
        byte[] iv = generateIV();
        byte[] plaintext = data.getBytes(StandardCharsets.UTF_8);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, iv);
        cipher.init(Cipher.ENCRYPT_MODE, masterKey, gcmSpec);
        
        byte[] ciphertext = cipher.doFinal(plaintext);
        
        ByteBuffer buffer = ByteBuffer.allocate(GCM_IV_SIZE + ciphertext.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        
        return Base64.getEncoder().encodeToString(buffer.array());
    }
    
    public String decryptData(String encryptedData) throws Exception {
        byte[] combined = Base64.getDecoder().decode(encryptedData);
        
        if (combined.length < GCM_IV_SIZE) {
            throw new IllegalArgumentException("Invalid encrypted data format");
        }
        
        ByteBuffer buffer = ByteBuffer.wrap(combined);
        
        byte[] iv = new byte[GCM_IV_SIZE];
        buffer.get(iv);
        
        byte[] ciphertext = new byte[combined.length - GCM_IV_SIZE];
        buffer.get(ciphertext);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, iv);
        cipher.init(Cipher.DECRYPT_MODE, masterKey, gcmSpec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }
    
    public String encryptWithDerivedKey(String data, String userId, String recordId) throws Exception {
        String derivationContext = userId + ":" + recordId;
        byte[] contextSalt = generateSaltFromContext(derivationContext);
        
        SecretKey derivedKey = deriveKeyPBKDF2(derivationContext, contextSalt);
        
        byte[] iv = generateIV();
        byte[] plaintext = data.getBytes(StandardCharsets.UTF_8);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, iv);
        cipher.init(Cipher.ENCRYPT_MODE, derivedKey, gcmSpec);
        
        byte[] ciphertext = cipher.doFinal(plaintext);
        
        ByteBuffer buffer = ByteBuffer.allocate(GCM_IV_SIZE + ciphertext.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        
        return Base64.getEncoder().encodeToString(buffer.array());
    }
    
    public String decryptWithDerivedKey(String encryptedData, String userId, String recordId) throws Exception {
        String derivationContext = userId + ":" + recordId;
        byte[] contextSalt = generateSaltFromContext(derivationContext);
        
        SecretKey derivedKey = deriveKeyPBKDF2(derivationContext, contextSalt);
        
        byte[] combined = Base64.getDecoder().decode(encryptedData);
        
        if (combined.length < GCM_IV_SIZE) {
            throw new IllegalArgumentException("Invalid encrypted data format");
        }
        
        ByteBuffer buffer = ByteBuffer.wrap(combined);
        
        byte[] iv = new byte[GCM_IV_SIZE];
        buffer.get(iv);
        
        byte[] ciphertext = new byte[combined.length - GCM_IV_SIZE];
        buffer.get(ciphertext);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, iv);
        cipher.init(Cipher.DECRYPT_MODE, derivedKey, gcmSpec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }
    
    private byte[] generateIV() {
        byte[] iv = new byte[GCM_IV_SIZE];
        secureRandom.nextBytes(iv);
        return iv;
    }
    
    private byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        return salt;
    }
    
    private byte[] generateSaltFromContext(String context) {
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        return salt;
    }
}
