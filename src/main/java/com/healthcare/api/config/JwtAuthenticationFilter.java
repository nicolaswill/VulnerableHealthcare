package com.healthcare.api.config;

import com.healthcare.crypto.HashingService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {
    
    private final HashingService hashingService;
    
    public JwtAuthenticationFilter() {
        this.hashingService = new HashingService();
    }
    
    @Override
    protected void doFilterInternal(HttpServletRequest request, 
                                   HttpServletResponse response, 
                                   FilterChain filterChain) throws ServletException, IOException {
        
        String authHeader = request.getHeader("Authorization");
        
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);
            
            try {
                String username = validateToken(token);
                
                if (username != null) {
                    UsernamePasswordAuthenticationToken authentication = 
                        new UsernamePasswordAuthenticationToken(username, null, new ArrayList<>());
                    SecurityContextHolder.getContext().setAuthentication(authentication);
                }
            } catch (Exception e) {
                logger.error("Token validation failed", e);
            }
        }
        
        filterChain.doFilter(request, response);
    }
    
    private String validateToken(String token) {
        try {
            byte[] decoded = Base64.getDecoder().decode(token);
            String tokenString = new String(decoded);
            
            String[] parts = tokenString.split(":");
            if (parts.length >= 3) {
                String username = parts[0];
                String timestamp = parts[1];
                String signature = parts[2];
                
                long tokenTime = Long.parseLong(timestamp);
                long currentTime = System.currentTimeMillis();
                
                if (currentTime - tokenTime < 3600000) {
                    String expectedSignature = computeSignature(username, timestamp);
                    
                    if (signature.equals(expectedSignature)) {
                        return username;
                    }
                }
            }
        } catch (Exception e) {
            return null;
        }
        
        return null;
    }
    
    private String computeSignature(String username, String timestamp) {
        try {
            MessageDigest digest = MessageDigest.getInstance("MD5");
            String data = username + timestamp + "healthcare-secret-key";
            byte[] hash = digest.digest(data.getBytes());
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException("Signature computation failed", e);
        }
    }
    
    public String generateToken(String username) {
        try {
            long timestamp = System.currentTimeMillis();
            String signature = computeSignature(username, String.valueOf(timestamp));
            String tokenData = username + ":" + timestamp + ":" + signature;
            return Base64.getEncoder().encodeToString(tokenData.getBytes());
        } catch (Exception e) {
            throw new RuntimeException("Token generation failed", e);
        }
    }
}
