package com.healthcare;

import com.healthcare.auth.AuthenticationService;
import com.healthcare.crypto.DataProtectionService;
import com.healthcare.crypto.EncryptionService;
import com.healthcare.crypto.HashingService;
import com.healthcare.models.MedicalRecord;
import com.healthcare.models.Patient;
import com.healthcare.models.UserSession;
import com.healthcare.services.AuditService;
import com.healthcare.services.MedicalRecordService;
import com.healthcare.services.PatientService;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Scanner;

public class HealthcareApp {
    
    private static final String MASTER_PASSWORD = "healthcare2025!secure";
    private static final String ENCRYPTION_PASSWORD = "encrypt123!";
    private static final String MAC_PASSWORD = "mac456!";
    
    private final PatientService patientService;
    private final MedicalRecordService recordService;
    private final AuthenticationService authService;
    private final AuditService auditService;
    private UserSession currentSession;
    
    public HealthcareApp() throws Exception {
        EncryptionService encryptionService = new EncryptionService(MASTER_PASSWORD);
        DataProtectionService protectionService = new DataProtectionService(ENCRYPTION_PASSWORD, MAC_PASSWORD);
        HashingService hashingService = new HashingService();
        
        this.patientService = new PatientService(encryptionService);
        this.recordService = new MedicalRecordService(protectionService);
        this.authService = new AuthenticationService(hashingService);
        this.auditService = new AuditService();
        
        initializeDefaultUsers();
        loadSampleData();
    }
    
    private void initializeDefaultUsers() throws Exception {
        authService.registerUser("dr.smith", "password123");
        authService.registerUser("admin", "admin2025");
        authService.registerUser("nurse.jones", "nurse456");
    }
    
    private void loadSampleData() {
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
        
        Patient patient3 = new Patient(
            "Robert", "Johnson",
            LocalDate.of(1990, 3, 10),
            "555-12-3456",
            "robert.j@email.com",
            "555-0102",
            "789 Pine Rd, City, State 12345",
            "INS003"
        );
        
        patientService.createPatient(patient1);
        patientService.createPatient(patient2);
        patientService.createPatient(patient3);
        
        MedicalRecord record1 = new MedicalRecord(
            patient1.getPatientId(),
            LocalDateTime.now().minusDays(5),
            "Type 2 Diabetes",
            "Increased thirst, frequent urination, fatigue",
            "Lifestyle modifications, medication",
            "Metformin 500mg twice daily",
            "Dr. Sarah Smith",
            "Patient shows good compliance with treatment plan"
        );
        
        MedicalRecord record2 = new MedicalRecord(
            patient1.getPatientId(),
            LocalDateTime.now().minusDays(30),
            "Hypertension",
            "Elevated blood pressure readings",
            "Antihypertensive medication",
            "Lisinopril 10mg daily",
            "Dr. Sarah Smith",
            "Blood pressure: 145/92. Started on ACE inhibitor."
        );
        
        MedicalRecord record3 = new MedicalRecord(
            patient2.getPatientId(),
            LocalDateTime.now().minusDays(2),
            "Acute Bronchitis",
            "Persistent cough, chest discomfort, mild fever",
            "Rest, fluids, medication",
            "Amoxicillin 500mg three times daily for 7 days",
            "Dr. Michael Johnson",
            "Chest X-ray clear. Symptoms should resolve in 7-10 days."
        );
        
        recordService.createRecord(record1);
        recordService.createRecord(record2);
        recordService.createRecord(record3);
        
        patient1.addMedicalRecord(record1);
        patient1.addMedicalRecord(record2);
        patient2.addMedicalRecord(record3);
    }
    
    public void run() {
        Scanner scanner = new Scanner(System.in);
        
        System.out.println("╔══════════════════════════════════════════════════════╗");
        System.out.println("║   Healthcare Patient Record Management System       ║");
        System.out.println("║              Version 1.0.0                           ║");
        System.out.println("╚══════════════════════════════════════════════════════╝\n");
        
        try {
            if (!performLogin(scanner)) {
                System.out.println("Login failed. Exiting...");
                return;
            }
            
            boolean running = true;
            while (running) {
                displayMenu();
                String choice = scanner.nextLine().trim();
                
                switch (choice) {
                    case "1" -> listAllPatients();
                    case "2" -> viewPatientDetails(scanner);
                    case "3" -> addNewPatient(scanner);
                    case "4" -> listMedicalRecords(scanner);
                    case "5" -> addMedicalRecord(scanner);
                    case "6" -> encryptPatientData(scanner);
                    case "7" -> encryptMedicalRecord(scanner);
                    case "8" -> viewAuditLogs();
                    case "9" -> viewStatistics();
                    case "0" -> {
                        performLogout();
                        running = false;
                    }
                    default -> System.out.println("Invalid option. Please try again.");
                }
            }
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
        } finally {
            scanner.close();
        }
    }
    
    private boolean performLogin(Scanner scanner) throws Exception {
        System.out.println("=== Login ===");
        System.out.print("Username: ");
        String username = scanner.nextLine().trim();
        System.out.print("Password: ");
        String password = scanner.nextLine().trim();
        
        currentSession = authService.login(username, password, "127.0.0.1");
        
        if (currentSession != null) {
            System.out.println("\n✓ Login successful! Welcome, " + username + "\n");
            auditService.logAction(
                currentSession.getUserId(),
                username,
                "LOGIN",
                "AUTH",
                currentSession.getSessionId(),
                "127.0.0.1"
            );
            return true;
        } else {
            System.out.println("\n✗ Login failed. Invalid credentials.\n");
            auditService.logFailedAction(
                "unknown",
                username,
                "LOGIN",
                "AUTH",
                "N/A",
                "127.0.0.1",
                "Invalid credentials"
            );
            return false;
        }
    }
    
    private void performLogout() {
        if (currentSession != null) {
            auditService.logAction(
                currentSession.getUserId(),
                currentSession.getUsername(),
                "LOGOUT",
                "AUTH",
                currentSession.getSessionId(),
                "127.0.0.1"
            );
            authService.logout(currentSession.getSessionToken());
            System.out.println("\n✓ Logged out successfully. Goodbye!\n");
        }
    }
    
    private void displayMenu() {
        System.out.println("\n┌──────────────────────────────────────┐");
        System.out.println("│            Main Menu                 │");
        System.out.println("├──────────────────────────────────────┤");
        System.out.println("│ 1. List All Patients                 │");
        System.out.println("│ 2. View Patient Details              │");
        System.out.println("│ 3. Add New Patient                   │");
        System.out.println("│ 4. List Medical Records              │");
        System.out.println("│ 5. Add Medical Record                │");
        System.out.println("│ 6. Encrypt Patient Data              │");
        System.out.println("│ 7. Encrypt Medical Record            │");
        System.out.println("│ 8. View Audit Logs                   │");
        System.out.println("│ 9. View Statistics                   │");
        System.out.println("│ 0. Logout and Exit                   │");
        System.out.println("└──────────────────────────────────────┘");
        System.out.print("Select option: ");
    }
    
    private void listAllPatients() {
        List<Patient> patients = patientService.getAllPatients();
        System.out.println("\n=== All Patients ===");
        System.out.println(String.format("%-36s %-25s %-12s %-25s", 
            "Patient ID", "Name", "DOB", "Email"));
        System.out.println("─".repeat(100));
        
        for (Patient p : patients) {
            System.out.println(String.format("%-36s %-25s %-12s %-25s",
                p.getPatientId(),
                p.getFullName(),
                p.getDateOfBirth(),
                p.getEmail()
            ));
        }
        
        auditService.logAction(
            currentSession.getUserId(),
            currentSession.getUsername(),
            "READ",
            "PATIENT_LIST",
            "ALL",
            "127.0.0.1"
        );
    }
    
    private void viewPatientDetails(Scanner scanner) {
        System.out.print("\nEnter Patient ID: ");
        String patientId = scanner.nextLine().trim();
        
        Patient patient = patientService.getPatient(patientId);
        
        if (patient == null) {
            System.out.println("✗ Patient not found.");
            return;
        }
        
        System.out.println("\n=== Patient Details ===");
        System.out.println("ID: " + patient.getPatientId());
        System.out.println("Name: " + patient.getFullName());
        System.out.println("Date of Birth: " + patient.getDateOfBirth());
        System.out.println("SSN: " + patient.getSsn());
        System.out.println("Email: " + patient.getEmail());
        System.out.println("Phone: " + patient.getPhoneNumber());
        System.out.println("Address: " + patient.getAddress());
        System.out.println("Insurance ID: " + patient.getInsuranceId());
        System.out.println("Medical Records: " + patient.getMedicalRecords().size());
        
        auditService.logAction(
            currentSession.getUserId(),
            currentSession.getUsername(),
            "READ",
            "PATIENT",
            patientId,
            "127.0.0.1"
        );
    }
    
    private void addNewPatient(Scanner scanner) {
        System.out.println("\n=== Add New Patient ===");
        System.out.print("First Name: ");
        String firstName = scanner.nextLine().trim();
        System.out.print("Last Name: ");
        String lastName = scanner.nextLine().trim();
        System.out.print("Date of Birth (YYYY-MM-DD): ");
        LocalDate dob = LocalDate.parse(scanner.nextLine().trim());
        System.out.print("SSN: ");
        String ssn = scanner.nextLine().trim();
        System.out.print("Email: ");
        String email = scanner.nextLine().trim();
        System.out.print("Phone: ");
        String phone = scanner.nextLine().trim();
        System.out.print("Address: ");
        String address = scanner.nextLine().trim();
        System.out.print("Insurance ID: ");
        String insuranceId = scanner.nextLine().trim();
        
        Patient patient = new Patient(firstName, lastName, dob, ssn, email, phone, address, insuranceId);
        patientService.createPatient(patient);
        
        System.out.println("\n✓ Patient created successfully!");
        System.out.println("Patient ID: " + patient.getPatientId());
        
        auditService.logAction(
            currentSession.getUserId(),
            currentSession.getUsername(),
            "CREATE",
            "PATIENT",
            patient.getPatientId(),
            "127.0.0.1"
        );
    }
    
    private void listMedicalRecords(Scanner scanner) {
        System.out.print("\nEnter Patient ID: ");
        String patientId = scanner.nextLine().trim();
        
        List<MedicalRecord> records = recordService.getRecordsByPatient(patientId);
        
        if (records.isEmpty()) {
            System.out.println("✗ No medical records found for this patient.");
            return;
        }
        
        System.out.println("\n=== Medical Records ===");
        for (MedicalRecord record : records) {
            System.out.println("\nRecord ID: " + record.getRecordId());
            System.out.println("Visit Date: " + record.getVisitDate());
            System.out.println("Diagnosis: " + record.getDiagnosis());
            System.out.println("Doctor: " + record.getDoctorName());
            System.out.println("Status: " + record.getStatus());
            System.out.println("Encrypted: " + (record.isEncrypted() ? "Yes" : "No"));
            System.out.println("─".repeat(50));
        }
        
        auditService.logAction(
            currentSession.getUserId(),
            currentSession.getUsername(),
            "READ",
            "MEDICAL_RECORD",
            patientId,
            "127.0.0.1"
        );
    }
    
    private void addMedicalRecord(Scanner scanner) {
        System.out.println("\n=== Add Medical Record ===");
        System.out.print("Patient ID: ");
        String patientId = scanner.nextLine().trim();
        System.out.print("Diagnosis: ");
        String diagnosis = scanner.nextLine().trim();
        System.out.print("Symptoms: ");
        String symptoms = scanner.nextLine().trim();
        System.out.print("Treatment: ");
        String treatment = scanner.nextLine().trim();
        System.out.print("Prescription: ");
        String prescription = scanner.nextLine().trim();
        System.out.print("Doctor Name: ");
        String doctorName = scanner.nextLine().trim();
        System.out.print("Doctor Notes: ");
        String doctorNotes = scanner.nextLine().trim();
        
        MedicalRecord record = new MedicalRecord(
            patientId, LocalDateTime.now(), diagnosis, symptoms,
            treatment, prescription, doctorName, doctorNotes
        );
        
        recordService.createRecord(record);
        patientService.addMedicalRecordToPatient(patientId, record);
        
        System.out.println("\n✓ Medical record created successfully!");
        System.out.println("Record ID: " + record.getRecordId());
        
        auditService.logAction(
            currentSession.getUserId(),
            currentSession.getUsername(),
            "CREATE",
            "MEDICAL_RECORD",
            record.getRecordId(),
            "127.0.0.1"
        );
    }
    
    private void encryptPatientData(Scanner scanner) {
        System.out.print("\nEnter Patient ID: ");
        String patientId = scanner.nextLine().trim();
        
        try {
            String encrypted = patientService.exportPatientData(patientId);
            System.out.println("\n✓ Patient data encrypted successfully!");
            System.out.println("Encrypted data (first 100 chars): " + 
                encrypted.substring(0, Math.min(100, encrypted.length())) + "...");
            
            auditService.logAction(
                currentSession.getUserId(),
                currentSession.getUsername(),
                "ENCRYPT",
                "PATIENT",
                patientId,
                "127.0.0.1"
            );
        } catch (Exception e) {
            System.out.println("✗ Encryption failed: " + e.getMessage());
        }
    }
    
    private void encryptMedicalRecord(Scanner scanner) {
        System.out.print("\nEnter Record ID: ");
        String recordId = scanner.nextLine().trim();
        System.out.print("Include integrity check? (yes/no): ");
        boolean includeIntegrity = scanner.nextLine().trim().equalsIgnoreCase("yes");
        
        try {
            String encrypted = recordService.encryptRecord(recordId, includeIntegrity);
            System.out.println("\n✓ Medical record encrypted successfully!");
            System.out.println("Encrypted data (first 100 chars): " + 
                encrypted.substring(0, Math.min(100, encrypted.length())) + "...");
            
            auditService.logAction(
                currentSession.getUserId(),
                currentSession.getUsername(),
                "ENCRYPT",
                "MEDICAL_RECORD",
                recordId,
                "127.0.0.1",
                "Integrity: " + includeIntegrity
            );
        } catch (Exception e) {
            System.out.println("✗ Encryption failed: " + e.getMessage());
        }
    }
    
    private void viewAuditLogs() {
        auditService.printRecentLogs(20);
        
        auditService.logAction(
            currentSession.getUserId(),
            currentSession.getUsername(),
            "READ",
            "AUDIT_LOG",
            "RECENT",
            "127.0.0.1"
        );
    }
    
    private void viewStatistics() {
        System.out.println("\n=== System Statistics ===");
        System.out.println("Total Patients: " + patientService.getPatientCount());
        System.out.println("Total Medical Records: " + recordService.getRecordCount());
        System.out.println("Encrypted Records: " + recordService.getEncryptedRecordCount());
        System.out.println("Active Sessions: " + authService.getActiveSessionCount());
        System.out.println("Total Users: " + authService.getRegisteredUserCount());
        System.out.println("Audit Logs: " + auditService.getTotalLogCount());
        System.out.println("Successful Actions: " + auditService.getSuccessfulActionCount());
        System.out.println("Failed Actions: " + auditService.getFailedActionCount());
        
        auditService.logAction(
            currentSession.getUserId(),
            currentSession.getUsername(),
            "READ",
            "STATISTICS",
            "SYSTEM",
            "127.0.0.1"
        );
    }
    
    public static void main(String[] args) {
        try {
            HealthcareApp app = new HealthcareApp();
            app.run();
        } catch (Exception e) {
            System.err.println("Fatal error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
}
