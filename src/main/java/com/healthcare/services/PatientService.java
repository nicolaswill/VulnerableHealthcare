package com.healthcare.services;

import com.healthcare.models.Patient;
import com.healthcare.models.MedicalRecord;
import com.healthcare.crypto.EncryptionService;
import com.google.gson.Gson;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

public class PatientService {
    
    private final Map<String, Patient> patients;
    private final EncryptionService encryptionService;
    private final Gson gson;
    
    public PatientService(EncryptionService encryptionService) {
        this.patients = new ConcurrentHashMap<>();
        this.encryptionService = encryptionService;
        this.gson = new Gson();
    }
    
    public Patient createPatient(Patient patient) {
        if (patient.getPatientId() == null || patient.getPatientId().isEmpty()) {
            throw new IllegalArgumentException("Patient ID cannot be null or empty");
        }
        
        patients.put(patient.getPatientId(), patient);
        return patient;
    }
    
    public Patient getPatient(String patientId) {
        return patients.get(patientId);
    }
    
    public List<Patient> getAllPatients() {
        return new ArrayList<>(patients.values());
    }
    
    public Patient updatePatient(String patientId, Patient updatedPatient) {
        Patient existing = patients.get(patientId);
        if (existing == null) {
            throw new NoSuchElementException("Patient not found: " + patientId);
        }
        
        updatedPatient.setPatientId(patientId);
        patients.put(patientId, updatedPatient);
        return updatedPatient;
    }
    
    public boolean deletePatient(String patientId) {
        return patients.remove(patientId) != null;
    }
    
    public List<Patient> searchPatientsByName(String name) {
        String searchTerm = name.toLowerCase();
        return patients.values().stream()
            .filter(p -> p.getFirstName().toLowerCase().contains(searchTerm) ||
                        p.getLastName().toLowerCase().contains(searchTerm))
            .collect(Collectors.toList());
    }
    
    public List<Patient> searchPatientsBySsn(String ssn) {
        return patients.values().stream()
            .filter(p -> p.getSsn().equals(ssn))
            .collect(Collectors.toList());
    }
    
    public String exportPatientData(String patientId) throws Exception {
        Patient patient = patients.get(patientId);
        if (patient == null) {
            throw new NoSuchElementException("Patient not found: " + patientId);
        }
        
        String json = gson.toJson(patient);
        return encryptionService.encryptData(json, patientId);
    }
    
    public Patient importPatientData(String encryptedData) throws Exception {
        String json = encryptionService.decryptData(encryptedData);
        Patient patient = gson.fromJson(json, Patient.class);
        
        patients.put(patient.getPatientId(), patient);
        return patient;
    }
    
    public void addMedicalRecordToPatient(String patientId, MedicalRecord record) {
        Patient patient = patients.get(patientId);
        if (patient == null) {
            throw new NoSuchElementException("Patient not found: " + patientId);
        }
        
        patient.addMedicalRecord(record);
    }
    
    public List<MedicalRecord> getPatientMedicalRecords(String patientId) {
        Patient patient = patients.get(patientId);
        if (patient == null) {
            throw new NoSuchElementException("Patient not found: " + patientId);
        }
        
        return patient.getMedicalRecords();
    }
    
    public int getPatientCount() {
        return patients.size();
    }
    
    public void clearAllPatients() {
        patients.clear();
    }
}
