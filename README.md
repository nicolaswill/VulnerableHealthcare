# Vulnerable Healthcare Management System

A Java healthcare patient record management system demo app designed for security training. This system intentionally contains cryptographic vulnerabilities for educational purposes.

## Project Structure

```
vulnerable-healthcare/
├── src/main/java/com/healthcare/
│   ├── HealthcareApp.java              # Main application entry point
│   ├── auth/
│   │   └── AuthenticationService.java  # User authentication & session management
│   ├── crypto/
│   │   ├── DataProtectionService.java  # Data encryption with integrity options
│   │   ├── EncryptionService.java      # Core encryption operations
│   │   ├── HashingService.java         # Password & data hashing
│   │   └── secure/                     # Secure reference implementations
│   │       ├── SecureDataProtectionService.java
│   │       ├── SecureEncryptionService.java
│   │       └── SecureHashingService.java
│   ├── models/
│   │   ├── AuditLog.java              # Audit logging data model
│   │   ├── MedicalRecord.java         # Patient medical record model
│   │   ├── Patient.java               # Patient information model
│   │   └── UserSession.java           # User session model
│   └── services/
│       ├── AuditService.java          # Audit logging service
│       ├── MedicalRecordService.java  # Medical record management
│       └── PatientService.java        # Patient data management
├── pom.xml                             # Maven configuration
├── README.md                           # This file
└── VULNERABILITIES.md                  # Detailed vulnerability documentation
```

## Build and Run

### Prerequisites
- Java 17 or higher
- Maven 3.6 or higher

### Build
```bash
mvn clean compile
```

### Run
```bash
mvn exec:java -Dexec.mainClass="com.healthcare.HealthcareApp"
```

### Test Login Credentials
- Username: `dr.smith` / Password: `password123`
- Username: `admin` / Password: `admin2025`
- Username: `nurse.jones` / Password: `nurse456`

## Features

- Patient record management with personal and medical information
- Medical record creation and retrieval
- User authentication with session management
- Data encryption for sensitive information
- Comprehensive audit logging
- Export/import functionality with encryption
- Statistical reporting

## Known Vulnerabilities

| # | Vulnerability | Location | Severity |
|---|---------------|----------|----------|
| 1 | IV Reuse via Deterministic Generation | `EncryptionService.java` lines 48-59 | **Critical** |
| 2 | MAC-then-Encrypt (Wrong Order) | `EncryptionService.java` lines 33-46 | **High** |
| 3 | Weak Hashing Algorithms (MD5, SHA-1) | `HashingService.java` lines 43, 49 | **High** |
| 4 | Predictable Key Derivation | `EncryptionService.java` lines 28-32 | **High** |
| 5 | Context-Dependent IV Reuse | `DataProtectionService.java` lines 115-131 | **Critical** |
| 6 | Non-PQC Ready Algorithms | All crypto classes | **Medium** |

See `VULNERABILITIES.md` for detailed analysis, exploitation techniques, and remediation guidance.

## Security Warning

⚠️ **THIS SOFTWARE CONTAINS INTENTIONAL SECURITY VULNERABILITIES**

This system is designed exclusively for:
- Security training and education
- Penetration testing practice
- Cryptographic vulnerability research
- Secure coding workshops

**DO NOT USE IN PRODUCTION ENVIRONMENTS**
