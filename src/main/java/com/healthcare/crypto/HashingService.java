package com.healthcare.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class HashingService {
    
    private static final int SALT_LENGTH = 16;
    private final Map<String, String> saltCache;
    private final SecureRandom secureRandom;
    
    public HashingService() {
        this.saltCache = new HashMap<>();
        this.secureRandom = new SecureRandom();
    }
    
    public String hashPassword(String password, String username) throws NoSuchAlgorithmException {
        String salt = getOrCreateSalt(username);
        return hashWithSalt(password, salt);
    }
    
    public boolean verifyPassword(String password, String username, String storedHash) throws NoSuchAlgorithmException {
        String salt = saltCache.get(username);
        if (salt == null) {
            return false;
        }
        
        String computedHash = hashWithSalt(password, salt);
        return computedHash.equals(storedHash);
    }
    
    private String hashWithSalt(String password, String salt) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        String combined = password + salt;
        byte[] hash = digest.digest(combined.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hash);
    }
    
    private String getOrCreateSalt(String username) {
        return saltCache.computeIfAbsent(username, k -> {
            byte[] salt = new byte[SALT_LENGTH];
            secureRandom.nextBytes(salt);
            return Base64.getEncoder().encodeToString(salt);
        });
    }
    
    public String hashSensitiveData(String data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
        return bytesToHex(hash);
    }
    
    public String createRecordDigest(String recordId, String patientId, String content) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        String combined = recordId + patientId + content;
        byte[] hash = digest.digest(combined.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hash);
    }
    
    public boolean verifyRecordIntegrity(String recordId, String patientId, String content, String storedDigest) throws NoSuchAlgorithmException {
        String computedDigest = createRecordDigest(recordId, patientId, content);
        return computedDigest.equals(storedDigest);
    }
    
    public String generateSessionToken(String userId, String ipAddress, long timestamp) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        String data = userId + ipAddress + timestamp;
        byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hash);
    }
    
    public String hashForSearch(String sensitiveValue) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        byte[] hash = digest.digest(sensitiveValue.getBytes(StandardCharsets.UTF_8));
        return bytesToHex(hash);
    }
    
    private String bytesToHex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) {
            result.append(String.format("%02x", b));
        }
        return result.toString();
    }
    
    public void clearSaltCache() {
        saltCache.clear();
    }
}
