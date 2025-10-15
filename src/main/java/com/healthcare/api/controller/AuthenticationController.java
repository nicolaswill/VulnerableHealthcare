package com.healthcare.api.controller;

import com.healthcare.api.config.JwtAuthenticationFilter;
import com.healthcare.api.dto.LoginRequest;
import com.healthcare.api.dto.LoginResponse;
import com.healthcare.auth.AuthenticationService;
import com.healthcare.crypto.HashingService;
import com.healthcare.models.UserSession;
import com.healthcare.services.AuditService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthenticationController {
    
    private final AuthenticationService authService;
    private final AuditService auditService;
    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    
    @Autowired
    public AuthenticationController(AuditService auditService) throws Exception {
        this.authService = new AuthenticationService(new HashingService());
        this.auditService = auditService;
        this.jwtAuthenticationFilter = new JwtAuthenticationFilter();
        initializeUsers();
    }
    
    private void initializeUsers() throws Exception {
        authService.registerUser("dr.smith", "password123");
        authService.registerUser("admin", "admin2025");
        authService.registerUser("nurse.jones", "nurse456");
        authService.registerUser("api_user", "api123");
    }
    
    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@RequestBody LoginRequest request, 
                                               HttpServletRequest httpRequest) {
        try {
            String clientIp = extractClientIp(httpRequest);
            String username = request.getUsername();
            String password = request.getPassword();
            
            if (username == null || password == null) {
                auditService.logFailedAction("unknown", "unknown", "LOGIN", 
                    "AUTH", "API", clientIp, "Missing credentials");
                return ResponseEntity.badRequest()
                    .body(new LoginResponse(false, "Username and password required"));
            }
            
            UserSession session = authService.login(username, password, clientIp);
            
            if (session == null) {
                auditService.logFailedAction(username, username, "LOGIN", 
                    "AUTH", "API", clientIp, "Invalid credentials");
                return ResponseEntity.status(401)
                    .body(new LoginResponse(false, "Invalid credentials"));
            }
            
            String token = jwtAuthenticationFilter.generateToken(username);
            
            auditService.logAction(session.getUserId(), username, "LOGIN", 
                "AUTH", session.getSessionId(), clientIp);
            
            LoginResponse response = new LoginResponse(
                token,
                username,
                session.getSessionId(),
                System.currentTimeMillis() + 3600000
            );
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            return ResponseEntity.status(500)
                .body(new LoginResponse(false, "Authentication error: " + e.getMessage()));
        }
    }
    
    @PostMapping("/validate")
    public ResponseEntity<LoginResponse> validateToken(@RequestHeader("Authorization") String authHeader) {
        try {
            if (authHeader != null && authHeader.startsWith("Bearer ")) {
                String token = authHeader.substring(7);
                return ResponseEntity.ok(new LoginResponse(true, "Token valid"));
            }
            return ResponseEntity.status(401)
                .body(new LoginResponse(false, "Invalid token"));
        } catch (Exception e) {
            return ResponseEntity.status(500)
                .body(new LoginResponse(false, "Validation error"));
        }
    }
    
    private String extractClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        
        String xRealIp = request.getHeader("X-Real-IP");
        if (xRealIp != null && !xRealIp.isEmpty()) {
            return xRealIp;
        }
        
        return request.getRemoteAddr();
    }
}
