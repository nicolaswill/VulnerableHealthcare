# Vulnerable Healthcare Management System - Workspace Instructions

This is a Maven-based Java healthcare patient record management system designed for security training purposes.

## Project Type

- **Language**: Java 17
- **Build Tool**: Maven
- **Framework**: Standalone Java application with cryptographic components

## Purpose

Educational security training project demonstrating cryptographic vulnerabilities in healthcare systems.

## Build & Run

```bash
mvn clean compile
mvn exec:java -Dexec.mainClass="com.healthcare.HealthcareApp"
```

## Testing

```bash
mvn test
```

## Key Packages

- `com.healthcare.crypto` - Cryptographic operations (vulnerable implementations)
- `com.healthcare.crypto.secure` - Secure reference implementations
- `com.healthcare.models` - Patient and medical record data models
- `com.healthcare.services` - Business logic for healthcare operations
- `com.healthcare.auth` - Authentication and session management
