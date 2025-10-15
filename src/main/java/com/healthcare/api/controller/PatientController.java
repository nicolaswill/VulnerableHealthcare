package com.healthcare.api.controller;

import com.healthcare.api.dto.PatientResponse;
import com.healthcare.crypto.EncryptionService;
import com.healthcare.models.Patient;
import com.healthcare.services.AuditService;
import com.healthcare.services.PatientService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.scheduling.annotation.Async;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDate;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/patients")
public class PatientController {
    
    private final PatientService patientService;
    private final AuditService auditService;
    private final EncryptionService encryptionService;
    
    @Autowired
    public PatientController(AuditService auditService) throws Exception {
        this.encryptionService = new EncryptionService("healthcare2025!secure");
        this.patientService = new PatientService(encryptionService);
        this.auditService = auditService;
        loadSamplePatients();
    }
    
    private void loadSamplePatients() {
        Patient patient1 = new Patient(
            "John", "Doe", 
            LocalDate.of(1980, 5, 15),
            "123-45-6789",
            "john.doe@email.com",
            "555-0100",
            "123 Main St, City, State 12345",
            "INS001"
        );
        
        Patient patient2 = new Patient(
            "Jane", "Smith",
            LocalDate.of(1975, 8, 22),
            "987-65-4321",
            "jane.smith@email.com",
            "555-0101",
            "456 Oak Ave, City, State 12345",
            "INS002"
        );
        
        patientService.createPatient(patient1);
        patientService.createPatient(patient2);
    }
    
    @GetMapping
    public ResponseEntity<List<PatientResponse>> getAllPatients(Authentication auth,
                                                                HttpServletRequest request) {
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        List<Patient> patients = patientService.getAllPatients();
        List<PatientResponse> responses = patients.stream()
            .map(PatientResponse::fromPatient)
            .collect(Collectors.toList());
        
        auditService.logAction(username, username, "READ", 
            "PATIENT_LIST", "ALL", clientIp);
        
        return ResponseEntity.ok(responses);
    }
    
    @GetMapping("/{patientId}")
    public ResponseEntity<PatientResponse> getPatient(@PathVariable String patientId,
                                                      Authentication auth,
                                                      HttpServletRequest request) {
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        Patient patient = patientService.getPatient(patientId);
        
        if (patient == null) {
            auditService.logFailedAction(username, username, "READ", 
                "PATIENT", patientId, clientIp, "Patient not found");
            return ResponseEntity.notFound().build();
        }
        
        auditService.logAction(username, username, "READ", 
            "PATIENT", patientId, clientIp);
        
        return ResponseEntity.ok(PatientResponse.fromPatient(patient));
    }
    
    @PostMapping
    public ResponseEntity<PatientResponse> createPatient(@RequestBody Patient patient,
                                                         Authentication auth,
                                                         HttpServletRequest request) {
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        try {
            Patient created = patientService.createPatient(patient);
            
            auditService.logAction(username, username, "CREATE", 
                "PATIENT", created.getPatientId(), clientIp);
            
            return ResponseEntity.ok(PatientResponse.fromPatient(created));
        } catch (Exception e) {
            auditService.logFailedAction(username, username, "CREATE", 
                "PATIENT", "N/A", clientIp, e.getMessage());
            return ResponseEntity.badRequest()
                .body(new PatientResponse(false, "Error creating patient: " + e.getMessage()));
        }
    }
    
    @PostMapping("/{patientId}/encrypt")
    @Async
    public CompletableFuture<ResponseEntity<PatientResponse>> encryptPatientData(
            @PathVariable String patientId,
            @RequestParam(required = false) String contextId,
            Authentication auth,
            HttpServletRequest request) {
        
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        return CompletableFuture.supplyAsync(() -> {
            try {
                String context = contextId != null ? contextId : patientId;
                String encrypted = patientService.exportPatientData(context);
                
                PatientResponse response = new PatientResponse(true, "Patient data encrypted");
                response.setPatientId(patientId);
                response.setEncryptedData(encrypted);
                
                auditService.logAction(username, username, "ENCRYPT", 
                    "PATIENT", patientId, clientIp, "Context: " + context);
                
                return ResponseEntity.ok(response);
            } catch (Exception e) {
                auditService.logFailedAction(username, username, "ENCRYPT", 
                    "PATIENT", patientId, clientIp, e.getMessage());
                return ResponseEntity.status(500)
                    .body(new PatientResponse(false, "Encryption failed: " + e.getMessage()));
            }
        });
    }
    
    @PostMapping("/import")
    @Async
    public CompletableFuture<ResponseEntity<PatientResponse>> importPatientData(
            @RequestBody String encryptedData,
            Authentication auth,
            HttpServletRequest request) {
        
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        return CompletableFuture.supplyAsync(() -> {
            try {
                Patient patient = patientService.importPatientData(encryptedData);
                
                auditService.logAction(username, username, "IMPORT", 
                    "PATIENT", patient.getPatientId(), clientIp);
                
                return ResponseEntity.ok(PatientResponse.fromPatient(patient));
            } catch (Exception e) {
                auditService.logFailedAction(username, username, "IMPORT", 
                    "PATIENT", "N/A", clientIp, e.getMessage());
                return ResponseEntity.status(500)
                    .body(new PatientResponse(false, "Import failed: " + e.getMessage()));
            }
        });
    }
    
    @GetMapping("/search")
    public ResponseEntity<List<PatientResponse>> searchPatients(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String ssn,
            Authentication auth,
            HttpServletRequest request) {
        
        String username = auth != null ? auth.getName() : "anonymous";
        String clientIp = extractClientIp(request);
        
        List<Patient> results;
        
        if (ssn != null && !ssn.isEmpty()) {
            results = patientService.searchPatientsBySsn(ssn);
            auditService.logAction(username, username, "SEARCH", 
                "PATIENT", "SSN", clientIp, "Query: " + ssn);
        } else if (name != null && !name.isEmpty()) {
            results = patientService.searchPatientsByName(name);
            auditService.logAction(username, username, "SEARCH", 
                "PATIENT", "NAME", clientIp, "Query: " + name);
        } else {
            return ResponseEntity.badRequest().build();
        }
        
        List<PatientResponse> responses = results.stream()
            .map(PatientResponse::fromPatient)
            .collect(Collectors.toList());
        
        return ResponseEntity.ok(responses);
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
