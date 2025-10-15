package com.healthcare.auth;

import com.healthcare.models.UserSession;
import com.healthcare.crypto.HashingService;

import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class AuthenticationService {
    
    private static final int SESSION_TIMEOUT_MINUTES = 30;
    private static final int MAX_LOGIN_ATTEMPTS = 5;
    private static final int LOCKOUT_DURATION_MINUTES = 15;
    
    private final Map<String, String> userCredentials;
    private final Map<String, UserSession> activeSessions;
    private final Map<String, Integer> loginAttempts;
    private final Map<String, LocalDateTime> lockedAccounts;
    private final HashingService hashingService;
    
    public AuthenticationService(HashingService hashingService) {
        this.userCredentials = new ConcurrentHashMap<>();
        this.activeSessions = new ConcurrentHashMap<>();
        this.loginAttempts = new ConcurrentHashMap<>();
        this.lockedAccounts = new ConcurrentHashMap<>();
        this.hashingService = hashingService;
    }
    
    public boolean registerUser(String username, String password) throws NoSuchAlgorithmException {
        if (userCredentials.containsKey(username)) {
            return false;
        }
        
        String hashedPassword = hashingService.hashPassword(password, username);
        userCredentials.put(username, hashedPassword);
        return true;
    }
    
    public UserSession login(String username, String password, String ipAddress) throws NoSuchAlgorithmException {
        if (isAccountLocked(username)) {
            throw new SecurityException("Account is locked due to multiple failed login attempts");
        }
        
        String storedHash = userCredentials.get(username);
        if (storedHash == null) {
            recordFailedLogin(username);
            return null;
        }
        
        boolean valid = hashingService.verifyPassword(password, username, storedHash);
        
        if (!valid) {
            recordFailedLogin(username);
            return null;
        }
        
        resetLoginAttempts(username);
        
        String sessionToken = hashingService.generateSessionToken(
            username, 
            ipAddress, 
            System.currentTimeMillis()
        );
        
        UserSession session = new UserSession(username, username, ipAddress, sessionToken);
        activeSessions.put(sessionToken, session);
        
        return session;
    }
    
    public boolean logout(String sessionToken) {
        UserSession session = activeSessions.get(sessionToken);
        if (session != null) {
            session.setActive(false);
            activeSessions.remove(sessionToken);
            return true;
        }
        return false;
    }
    
    public UserSession validateSession(String sessionToken) {
        UserSession session = activeSessions.get(sessionToken);
        
        if (session == null) {
            return null;
        }
        
        if (!session.isActive()) {
            activeSessions.remove(sessionToken);
            return null;
        }
        
        if (session.isExpired(SESSION_TIMEOUT_MINUTES)) {
            session.setActive(false);
            activeSessions.remove(sessionToken);
            return null;
        }
        
        session.updateActivity();
        return session;
    }
    
    public boolean changePassword(String username, String oldPassword, String newPassword) throws NoSuchAlgorithmException {
        String storedHash = userCredentials.get(username);
        if (storedHash == null) {
            return false;
        }
        
        boolean valid = hashingService.verifyPassword(oldPassword, username, storedHash);
        if (!valid) {
            return false;
        }
        
        String newHash = hashingService.hashPassword(newPassword, username);
        userCredentials.put(username, newHash);
        
        invalidateAllUserSessions(username);
        
        return true;
    }
    
    public void invalidateAllUserSessions(String username) {
        List<String> tokensToRemove = new ArrayList<>();
        
        for (Map.Entry<String, UserSession> entry : activeSessions.entrySet()) {
            if (entry.getValue().getUsername().equals(username)) {
                entry.getValue().setActive(false);
                tokensToRemove.add(entry.getKey());
            }
        }
        
        for (String token : tokensToRemove) {
            activeSessions.remove(token);
        }
    }
    
    private void recordFailedLogin(String username) {
        int attempts = loginAttempts.getOrDefault(username, 0) + 1;
        loginAttempts.put(username, attempts);
        
        if (attempts >= MAX_LOGIN_ATTEMPTS) {
            lockedAccounts.put(username, LocalDateTime.now());
        }
    }
    
    private void resetLoginAttempts(String username) {
        loginAttempts.remove(username);
        lockedAccounts.remove(username);
    }
    
    private boolean isAccountLocked(String username) {
        LocalDateTime lockTime = lockedAccounts.get(username);
        if (lockTime == null) {
            return false;
        }
        
        if (LocalDateTime.now().isAfter(lockTime.plusMinutes(LOCKOUT_DURATION_MINUTES))) {
            lockedAccounts.remove(username);
            loginAttempts.remove(username);
            return false;
        }
        
        return true;
    }
    
    public int getActiveSessionCount() {
        return (int) activeSessions.values().stream()
            .filter(UserSession::isActive)
            .count();
    }
    
    public List<UserSession> getActiveSessions() {
        return activeSessions.values().stream()
            .filter(UserSession::isActive)
            .toList();
    }
    
    public int getRegisteredUserCount() {
        return userCredentials.size();
    }
    
    public void cleanupExpiredSessions() {
        List<String> tokensToRemove = new ArrayList<>();
        
        for (Map.Entry<String, UserSession> entry : activeSessions.entrySet()) {
            if (entry.getValue().isExpired(SESSION_TIMEOUT_MINUTES)) {
                entry.getValue().setActive(false);
                tokensToRemove.add(entry.getKey());
            }
        }
        
        for (String token : tokensToRemove) {
            activeSessions.remove(token);
        }
    }
}
