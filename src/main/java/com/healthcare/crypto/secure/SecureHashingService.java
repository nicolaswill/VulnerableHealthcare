package com.healthcare.crypto.secure;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class SecureHashingService {
    
    private static final int PBKDF2_ITERATIONS = 100000;
    private static final int HASH_LENGTH = 256;
    private static final int SALT_LENGTH = 32;
    
    private final Map<String, byte[]> saltStore;
    private final SecureRandom secureRandom;
    
    public SecureHashingService() {
        this.saltStore = new HashMap<>();
        this.secureRandom = new SecureRandom();
    }
    
    public String hashPassword(String password, String username) 
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        byte[] salt = getOrCreateSalt(username);
        return hashPasswordWithPBKDF2(password, salt);
    }
    
    public boolean verifyPassword(String password, String username, String storedHash) 
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        byte[] salt = saltStore.get(username);
        if (salt == null) {
            return false;
        }
        
        String computedHash = hashPasswordWithPBKDF2(password, salt);
        return MessageDigest.isEqual(
            computedHash.getBytes(StandardCharsets.UTF_8),
            storedHash.getBytes(StandardCharsets.UTF_8)
        );
    }
    
    private String hashPasswordWithPBKDF2(String password, byte[] salt) 
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, HASH_LENGTH);
        byte[] hash = factory.generateSecret(spec).getEncoded();
        return Base64.getEncoder().encodeToString(hash);
    }
    
    private byte[] getOrCreateSalt(String username) {
        return saltStore.computeIfAbsent(username, k -> {
            byte[] salt = new byte[SALT_LENGTH];
            secureRandom.nextBytes(salt);
            return salt;
        });
    }
    
    public String hashSensitiveData(String data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
        return bytesToHex(hash);
    }
    
    public String createRecordDigest(String recordId, String patientId, String content) 
            throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        String combined = recordId + patientId + content;
        byte[] hash = digest.digest(combined.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hash);
    }
    
    public boolean verifyRecordIntegrity(String recordId, String patientId, String content, String storedDigest) 
            throws NoSuchAlgorithmException {
        String computedDigest = createRecordDigest(recordId, patientId, content);
        return MessageDigest.isEqual(
            computedDigest.getBytes(StandardCharsets.UTF_8),
            storedDigest.getBytes(StandardCharsets.UTF_8)
        );
    }
    
    public String generateSessionToken(String userId, String ipAddress, long timestamp) {
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        
        String data = userId + ipAddress + timestamp + Base64.getEncoder().encodeToString(randomBytes);
        
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }
    
    public String hashForSearch(String sensitiveValue) throws NoSuchAlgorithmException {
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        
        try {
            return hashPasswordWithPBKDF2(sensitiveValue, salt);
        } catch (InvalidKeySpecException e) {
            throw new RuntimeException("Error hashing for search", e);
        }
    }
    
    private String bytesToHex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) {
            result.append(String.format("%02x", b));
        }
        return result.toString();
    }
    
    public void clearSaltStore() {
        saltStore.clear();
    }
}
