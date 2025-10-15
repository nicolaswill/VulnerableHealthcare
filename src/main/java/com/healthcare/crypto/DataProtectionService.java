package com.healthcare.crypto;

import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

public class DataProtectionService {
    
    private static final String ALGORITHM = "AES";
    private static final String CIPHER_MODE = "AES/CBC/PKCS5Padding";
    private static final int IV_SIZE = 16;
    
    private final SecretKey encryptionKey;
    private final SecretKey macKey;
    
    public DataProtectionService(String encryptionPassword, String macPassword) throws NoSuchAlgorithmException {
        this.encryptionKey = deriveKeyFromPassword(encryptionPassword);
        this.macKey = deriveKeyFromPassword(macPassword);
    }
    
    private SecretKey deriveKeyFromPassword(String password) throws NoSuchAlgorithmException {
        java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(password.getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(hash, ALGORITHM);
    }
    
    public String protectData(String plaintext, boolean includeIntegrity) throws Exception {
        byte[] iv = generateIV();
        byte[] data = plaintext.getBytes(StandardCharsets.UTF_8);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, ivSpec);
        
        byte[] encrypted = cipher.doFinal(data);
        
        if (includeIntegrity) {
            return encodeWithMAC(iv, encrypted);
        } else {
            return encodeWithoutMAC(iv, encrypted);
        }
    }
    
    public String unprotectData(String protectedData, boolean hasIntegrity) throws Exception {
        if (hasIntegrity) {
            return decodeWithMAC(protectedData);
        } else {
            return decodeWithoutMAC(protectedData);
        }
    }
    
    private String encodeWithMAC(byte[] iv, byte[] ciphertext) throws NoSuchAlgorithmException, InvalidKeyException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        byte[] macValue = mac.doFinal(ciphertext);
        
        ByteBuffer buffer = ByteBuffer.allocate(IV_SIZE + ciphertext.length + macValue.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        buffer.put(macValue);
        
        return Base64.getEncoder().encodeToString(buffer.array());
    }
    
    private String encodeWithoutMAC(byte[] iv, byte[] ciphertext) {
        ByteBuffer buffer = ByteBuffer.allocate(IV_SIZE + ciphertext.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        
        return Base64.getEncoder().encodeToString(buffer.array());
    }
    
    private String decodeWithMAC(String protectedData) throws Exception {
        byte[] combined = Base64.getDecoder().decode(protectedData);
        
        if (combined.length < IV_SIZE + 32) {
            throw new IllegalArgumentException("Invalid data format");
        }
        
        ByteBuffer buffer = ByteBuffer.wrap(combined);
        
        byte[] iv = new byte[IV_SIZE];
        buffer.get(iv);
        
        byte[] ciphertext = new byte[combined.length - IV_SIZE - 32];
        buffer.get(ciphertext);
        
        byte[] receivedMac = new byte[32];
        buffer.get(receivedMac);
        
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        byte[] calculatedMac = mac.doFinal(ciphertext);
        
        if (!java.security.MessageDigest.isEqual(receivedMac, calculatedMac)) {
            throw new SecurityException("Integrity check failed");
        }
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.DECRYPT_MODE, encryptionKey, ivSpec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }
    
    private String decodeWithoutMAC(String protectedData) throws Exception {
        byte[] combined = Base64.getDecoder().decode(protectedData);
        
        if (combined.length < IV_SIZE) {
            throw new IllegalArgumentException("Invalid data format");
        }
        
        ByteBuffer buffer = ByteBuffer.wrap(combined);
        
        byte[] iv = new byte[IV_SIZE];
        buffer.get(iv);
        
        byte[] ciphertext = new byte[combined.length - IV_SIZE];
        buffer.get(ciphertext);
        
        Cipher cipher = Cipher.getInstance(CIPHER_MODE);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.DECRYPT_MODE, encryptionKey, ivSpec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }
    
    private byte[] generateIV() {
        byte[] iv = new byte[IV_SIZE];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);
        return iv;
    }
    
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
}
