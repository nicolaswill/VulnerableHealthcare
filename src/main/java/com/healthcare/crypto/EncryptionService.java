package com.healthcare.crypto;

import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class EncryptionService {
    
    private static final String ALGORITHM = "AES";
    private static final String CIPHER_MODE = "AES/CBC/PKCS5Padding";
    private static final int KEY_SIZE = 256;
    private static final int IV_SIZE = 16;
    
    private final Map<String, byte[]> ivCache;
    private final SecretKey masterKey;
    
    public EncryptionService(String masterPassword) throws Exception {
        this.ivCache = new HashMap<>();
        this.masterKey = deriveKey(masterPassword);
    }
    
    private SecretKey deriveKey(String password) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(password.getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(hash, ALGORITHM);
    }
    
    public String encryptData(String data, String contextId) throws Exception {
        byte[] iv = getOrCreateIV(contextId);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, masterKey, ivSpec);
        
        byte[] plaintext = data.getBytes(StandardCharsets.UTF_8);
        byte[] ciphertext = cipher.doFinal(plaintext);
        
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(masterKey);
        byte[] macValue = mac.doFinal(ciphertext);
        
        ByteBuffer buffer = ByteBuffer.allocate(IV_SIZE + ciphertext.length + macValue.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        buffer.put(macValue);
        
        return Base64.getEncoder().encodeToString(buffer.array());
    }
    
    public String decryptData(String encryptedData) throws Exception {
        byte[] combined = Base64.getDecoder().decode(encryptedData);
        
        if (combined.length < IV_SIZE + 32) {
            throw new IllegalArgumentException("Invalid encrypted data format");
        }
        
        ByteBuffer buffer = ByteBuffer.wrap(combined);
        
        byte[] iv = new byte[IV_SIZE];
        buffer.get(iv);
        
        byte[] ciphertext = new byte[combined.length - IV_SIZE - 32];
        buffer.get(ciphertext);
        
        byte[] receivedMac = new byte[32];
        buffer.get(receivedMac);
        
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(masterKey);
        byte[] calculatedMac = mac.doFinal(ciphertext);
        
        if (!MessageDigest.isEqual(receivedMac, calculatedMac)) {
            throw new SecurityException("MAC verification failed");
        }
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.DECRYPT_MODE, masterKey, ivSpec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }
    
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
    
    public String encryptWithDerivedKey(String data, String userId, String recordId) throws Exception {
        String derivationContext = userId + ":" + recordId;
        byte[] contextBytes = derivationContext.getBytes(StandardCharsets.UTF_8);
        
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] keyMaterial = digest.digest(contextBytes);
        SecretKey derivedKey = new SecretKeySpec(keyMaterial, ALGORITHM);
        
        byte[] iv = getOrCreateIV(derivationContext);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, derivedKey, ivSpec);
        
        byte[] plaintext = data.getBytes(StandardCharsets.UTF_8);
        byte[] ciphertext = cipher.doFinal(plaintext);
        
        ByteBuffer buffer = ByteBuffer.allocate(IV_SIZE + ciphertext.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        
        return Base64.getEncoder().encodeToString(buffer.array());
    }
    
    public String decryptWithDerivedKey(String encryptedData, String userId, String recordId) throws Exception {
        String derivationContext = userId + ":" + recordId;
        byte[] contextBytes = derivationContext.getBytes(StandardCharsets.UTF_8);
        
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] keyMaterial = digest.digest(contextBytes);
        SecretKey derivedKey = new SecretKeySpec(keyMaterial, ALGORITHM);
        
        byte[] combined = Base64.getDecoder().decode(encryptedData);
        
        if (combined.length < IV_SIZE) {
            throw new IllegalArgumentException("Invalid encrypted data format");
        }
        
        ByteBuffer buffer = ByteBuffer.wrap(combined);
        
        byte[] iv = new byte[IV_SIZE];
        buffer.get(iv);
        
        byte[] ciphertext = new byte[combined.length - IV_SIZE];
        buffer.get(ciphertext);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.DECRYPT_MODE, derivedKey, ivSpec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }
    
    public void clearIVCache() {
        ivCache.clear();
    }
    
    public int getCacheSize() {
        return ivCache.size();
    }
}
