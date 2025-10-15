package com.healthcare.api.controller;

import com.healthcare.api.dto.EncryptionRequest;
import com.healthcare.crypto.DataProtectionService;
import com.healthcare.crypto.EncryptionService;
import com.healthcare.crypto.HashingService;
import com.healthcare.models.MedicalRecord;
import com.healthcare.services.AuditService;
import com.healthcare.services.MedicalRecordService;
import com.google.gson.Gson;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.scheduling.annotation.Async;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

@RestController
@RequestMapping("/api/records")
public class MedicalRecordController {
    
    private final MedicalRecordService recordService;
    private final AuditService auditService;
    private final EncryptionService encryptionService;
    private final DataProtectionService protectionService;
    private final HashingService hashingService;
    private final Gson gson;
    
    @Autowired
    public MedicalRecordController(AuditService auditService) throws Exception {
        this.encryptionService = new EncryptionService("healthcare2025!secure");
        this.protectionService = new DataProtectionService("encrypt123!", "mac456!");
        this.hashingService = new HashingService();
        this.recordService = new MedicalRecordService(protectionService);
        this.auditService = auditService;
        this.gson = new Gson();
        loadSampleRecords();
    }
    
    private void loadSampleRecords() {
        MedicalRecord record1 = new MedicalRecord(
            "patient-001",
            LocalDateTime.now().minusDays(5),
            "Type 2 Diabetes",
            "Increased thirst, frequent urination",
            "Lifestyle modifications",
            "Metformin 500mg",
            "Dr. Smith",
            "Good compliance"
        );
        
        recordService.createRecord(record1);
    }
    
    @GetMapping("/patient/{patientId}")
    public ResponseEntity<List<MedicalRecord>> getRecordsByPatient(
            @PathVariable String patientId,
            Authentication auth,
            HttpServletRequest request) {
        
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        List<MedicalRecord> records = recordService.getRecordsByPatient(patientId);
        
        auditService.logAction(username, username, "READ", 
            "MEDICAL_RECORD", patientId, clientIp);
        
        return ResponseEntity.ok(records);
    }
    
    @PostMapping
    public ResponseEntity<MedicalRecord> createRecord(@RequestBody MedicalRecord record,
                                                      Authentication auth,
                                                      HttpServletRequest request) {
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        try {
            MedicalRecord created = recordService.createRecord(record);
            
            auditService.logAction(username, username, "CREATE", 
                "MEDICAL_RECORD", created.getRecordId(), clientIp);
            
            return ResponseEntity.ok(created);
        } catch (Exception e) {
            auditService.logFailedAction(username, username, "CREATE", 
                "MEDICAL_RECORD", "N/A", clientIp, e.getMessage());
            return ResponseEntity.badRequest().build();
        }
    }
    
    @PostMapping("/encrypt")
    @Async
    public CompletableFuture<ResponseEntity<Map<String, String>>> encryptRecord(
            @RequestBody EncryptionRequest encRequest,
            Authentication auth,
            HttpServletRequest request) {
        
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        return CompletableFuture.supplyAsync(() -> {
            try {
                String encrypted;
                String method;
                
                String algorithm = encRequest.getAlgorithm();
                String contextId = encRequest.getContextId();
                String data = encRequest.getData();
                boolean includeIntegrity = encRequest.isIncludeIntegrity();
                
                if ("context-based".equals(algorithm) && contextId != null) {
                    encrypted = encryptionService.encryptData(data, contextId);
                    method = "context-based-encryption";
                } else if ("static-iv".equals(algorithm) && contextId != null) {
                    encrypted = protectionService.protectWithStaticIV(data, contextId);
                    method = "static-iv-encryption";
                } else if (includeIntegrity) {
                    encrypted = protectionService.protectData(data, true);
                    method = "with-integrity";
                } else {
                    encrypted = protectionService.protectData(data, false);
                    method = "without-integrity";
                }
                
                Map<String, String> response = new HashMap<>();
                response.put("encrypted", encrypted);
                response.put("method", method);
                response.put("contextId", contextId);
                
                auditService.logAction(username, username, "ENCRYPT", 
                    "MEDICAL_RECORD", "DATA", clientIp, "Method: " + method);
                
                return ResponseEntity.ok(response);
                
            } catch (Exception e) {
                auditService.logFailedAction(username, username, "ENCRYPT", 
                    "MEDICAL_RECORD", "DATA", clientIp, e.getMessage());
                
                Map<String, String> error = new HashMap<>();
                error.put("error", e.getMessage());
                return ResponseEntity.status(500).body(error);
            }
        });
    }
    
    @PostMapping("/decrypt")
    @Async
    public CompletableFuture<ResponseEntity<Map<String, String>>> decryptRecord(
            @RequestBody Map<String, Object> request,
            Authentication auth,
            HttpServletRequest httpRequest) {
        
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(httpRequest);
        
        return CompletableFuture.supplyAsync(() -> {
            try {
                String encrypted = (String) request.get("encrypted");
                Boolean hasIntegrity = (Boolean) request.getOrDefault("hasIntegrity", false);
                
                String decrypted;
                
                if (hasIntegrity) {
                    decrypted = protectionService.unprotectData(encrypted, true);
                } else {
                    decrypted = protectionService.unprotectData(encrypted, false);
                }
                
                Map<String, String> response = new HashMap<>();
                response.put("decrypted", decrypted);
                
                auditService.logAction(username, username, "DECRYPT", 
                    "MEDICAL_RECORD", "DATA", clientIp);
                
                return ResponseEntity.ok(response);
                
            } catch (Exception e) {
                auditService.logFailedAction(username, username, "DECRYPT", 
                    "MEDICAL_RECORD", "DATA", clientIp, e.getMessage());
                
                Map<String, String> error = new HashMap<>();
                error.put("error", e.getMessage());
                return ResponseEntity.status(500).body(error);
            }
        });
    }
    
    @PostMapping("/{recordId}/process")
    @Async
    public CompletableFuture<ResponseEntity<Map<String, Object>>> processRecord(
            @PathVariable String recordId,
            @RequestBody Map<String, String> processingParams,
            Authentication auth,
            HttpServletRequest request) {
        
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        return CompletableFuture.supplyAsync(() -> {
            try {
                MedicalRecord record = recordService.getRecord(recordId);
                
                if (record == null) {
                    auditService.logFailedAction(username, username, "PROCESS", 
                        "MEDICAL_RECORD", recordId, clientIp, "Record not found");
                    return ResponseEntity.notFound().build();
                }
                
                String operation = processingParams.get("operation");
                String context = processingParams.getOrDefault("context", recordId);
                
                Map<String, Object> result = new HashMap<>();
                
                if ("hash".equals(operation)) {
                    String hash = hashingService.hashSensitiveData(record.getDiagnosis());
                    result.put("hash", hash);
                    result.put("algorithm", "MD5");
                } else if ("encrypt-field".equals(operation)) {
                    String field = processingParams.get("field");
                    String encrypted = recordService.encryptSensitiveField(
                        record.getDiagnosis(), context);
                    result.put("encrypted", encrypted);
                    result.put("field", field);
                } else {
                    result.put("record", record);
                }
                
                auditService.logAction(username, username, "PROCESS", 
                    "MEDICAL_RECORD", recordId, clientIp, "Operation: " + operation);
                
                return ResponseEntity.ok(result);
                
            } catch (Exception e) {
                auditService.logFailedAction(username, username, "PROCESS", 
                    "MEDICAL_RECORD", recordId, clientIp, e.getMessage());
                
                Map<String, Object> error = new HashMap<>();
                error.put("error", e.getMessage());
                return ResponseEntity.status(500).body(error);
            }
        });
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
