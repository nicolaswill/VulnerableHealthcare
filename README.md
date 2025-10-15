# Vulnerable Healthcare Management System

A Java healthcare patient record management system demo app designed for security training. This system intentionally contains cryptographic vulnerabilities for educational purposes.

## ⚠️ CRITICAL SECURITY WARNINGS

**DO NOT RUN THE WEB SERVER ON ANY NON-ISOLATED NETWORK**

This application contains intentional, severe security vulnerabilities:
- The REST API server (Spring Boot) should **ONLY** be run in completely isolated environments
- **NEVER** expose this server to the internet, corporate networks, or any shared networks
- Only run on localhost or isolated virtual machines with no network connectivity
- Contains exploitable authentication bypass, token forgery, and cryptographic weaknesses
- Designed exclusively for security training in controlled lab environments

**DISCLAIMER:** This code was generated with AI assistance (GitHub Copilot) and may contain errors, inconsistencies, or additional undocumented vulnerabilities. Use at your own risk for educational purposes only. Always review code thoroughly before use.

## Project Structure

```
vulnerable-healthcare/
├── src/main/java/com/healthcare/
│   ├── HealthcareApp.java                    # CLI application entry point
│   ├── HealthcareApiApplication.java         # Spring Boot REST API application
│   ├── api/
│   │   ├── config/
│   │   │   ├── JwtAuthenticationFilter.java  # Vulnerable JWT auth filter
│   │   │   ├── SecurityConfig.java           # Spring Security configuration
│   │   │   └── ServiceConfig.java            # Bean configuration
│   │   ├── controller/
│   │   │   ├── AuthenticationController.java # Auth endpoints (vulnerable)
│   │   │   ├── PatientController.java        # Patient REST endpoints
│   │   │   └── MedicalRecordController.java  # Medical record REST endpoints
│   │   └── dto/
│   │       ├── LoginRequest.java             # Login request payload
│   │       ├── LoginResponse.java            # Login response with JWT
│   │       ├── EncryptionRequest.java        # Encryption parameters (user-controlled)
│   │       └── PatientResponse.java          # Patient API response
│   ├── auth/
│   │   └── AuthenticationService.java        # User authentication & session management
│   ├── crypto/
│   │   ├── DataProtectionService.java        # Data encryption with integrity options
│   │   ├── EncryptionService.java            # Core encryption operations (vulnerable)
│   │   ├── HashingService.java               # Password & data hashing (MD5/SHA-1)
│   │   └── secure/                           # Secure reference implementations
│   │       ├── SecureDataProtectionService.java
│   │       ├── SecureEncryptionService.java
│   │       └── SecureHashingService.java
│   ├── models/
│   │   ├── AuditLog.java                     # Audit logging data model
│   │   ├── MedicalRecord.java                # Patient medical record model
│   │   ├── Patient.java                      # Patient information model
│   │   └── UserSession.java                  # User session model
│   └── services/
│       ├── AuditService.java                 # Audit logging service
│       ├── MedicalRecordService.java         # Medical record management
│       └── PatientService.java               # Patient data management
├── src/main/resources/
│   └── application.properties                # Spring Boot configuration
├── pom.xml                                   # Maven configuration (Spring Boot)
├── test-api.sh                               # API testing script
├── README.md                                 # This file
├── VULNERABILITIES.md                        # Detailed crypto vulnerability analysis
└── API_VULNERABILITIES.md                    # REST API vulnerability documentation
```

## Build and Run

### Prerequisites
- Java 17 or higher
- Maven 3.6 or higher

### Build
```bash
mvn clean compile
```

### Run CLI Application
```bash
mvn exec:java -Dexec.mainClass="com.healthcare.HealthcareApp"
```

### Run REST API Server

⚠️ **DANGER: Only run in completely isolated environments!**

```bash
# ONLY run on isolated localhost - NEVER on networked systems
mvn spring-boot:run
```

The API will be available at `http://localhost:8080`

**SECURITY NOTICE:** The REST API contains severe vulnerabilities including authentication bypass, JWT forgery, and cryptographic weaknesses. Run only in isolated virtual machines or air-gapped networks for training purposes.

### Test Login Credentials
- Username: `dr.smith` / Password: `password123`
- Username: `admin` / Password: `admin2025`
- Username: `nurse.jones` / Password: `nurse456`
- Username: `api_user` / Password: `api123`

## Features

### CLI Application
- Patient record management with personal and medical information
- Medical record creation and retrieval
- User authentication with session management
- Data encryption for sensitive information
- Comprehensive audit logging
- Export/import functionality with encryption
- Statistical reporting

### REST API
- Spring Boot REST endpoints for remote access
- JWT-based authentication (vulnerable)
- Async processing of encryption operations
- Patient and medical record management
- Network-based cryptographic operations
- Remote input validation (flawed)

## Known Vulnerabilities

| # | Vulnerability | Location | Severity |
|---|---------------|----------|----------|
| 1 | IV Reuse via Deterministic Generation | `EncryptionService.java` lines 48-59 | **Critical** |
| 2 | MAC-then-Encrypt (Wrong Order) | `EncryptionService.java` lines 33-46 | **High** |
| 3 | Weak Hashing Algorithms (MD5, SHA-1) | `HashingService.java` lines 43, 49 | **High** |
| 4 | Predictable Key Derivation | `EncryptionService.java` lines 28-32 | **High** |
| 5 | Context-Dependent IV Reuse | `DataProtectionService.java` lines 115-131 | **Critical** |
| 6 | Non-PQC Ready Algorithms | All crypto classes | **Medium** |
| 7 | Weak JWT Implementation (MD5 Signature) | `JwtAuthenticationFilter.java` lines 81-90 | **Critical** |
| 8 | Timing Attack in Token Validation | `JwtAuthenticationFilter.java` lines 51-74 | **High** |
| 9 | Unvalidated Remote Input Processing | `MedicalRecordController.java` lines 95-130 | **High** |

See `VULNERABILITIES.md` for detailed analysis, exploitation techniques, and remediation guidance.

## API Examples

### Login and Get Token
```bash
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"api_user","password":"api123","ipAddress":"127.0.0.1"}'
```

### Get All Patients
```bash
curl -X GET http://localhost:8080/api/patients \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### Encrypt Data with Context (Vulnerable)
```bash
curl -X POST http://localhost:8080/api/records/encrypt \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "data":"Sensitive medical diagnosis",
    "contextId":"patient-123",
    "algorithm":"context-based",
    "includeIntegrity":false
  }'
```

### Process Medical Record
```bash
curl -X POST http://localhost:8080/api/records/record-id-123/process \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{"operation":"hash","context":"diagnosis-field"}'
```

## Security Warning

⚠️ **THIS SOFTWARE CONTAINS INTENTIONAL SECURITY VULNERABILITIES**

This system is designed exclusively for:
- Security training and education
- Penetration testing practice
- Cryptographic vulnerability research
- Secure coding workshops

**DO NOT USE IN PRODUCTION ENVIRONMENTS**
