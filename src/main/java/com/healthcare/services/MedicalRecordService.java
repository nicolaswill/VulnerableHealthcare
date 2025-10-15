package com.healthcare.services;

import com.healthcare.models.MedicalRecord;
import com.healthcare.crypto.DataProtectionService;
import com.google.gson.Gson;

import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

public class MedicalRecordService {
    
    private final Map<String, MedicalRecord> records;
    private final DataProtectionService protectionService;
    private final Gson gson;
    
    public MedicalRecordService(DataProtectionService protectionService) {
        this.records = new ConcurrentHashMap<>();
        this.protectionService = protectionService;
        this.gson = new Gson();
    }
    
    public MedicalRecord createRecord(MedicalRecord record) {
        if (record.getRecordId() == null || record.getRecordId().isEmpty()) {
            throw new IllegalArgumentException("Record ID cannot be null or empty");
        }
        
        records.put(record.getRecordId(), record);
        return record;
    }
    
    public MedicalRecord getRecord(String recordId) {
        return records.get(recordId);
    }
    
    public List<MedicalRecord> getRecordsByPatient(String patientId) {
        return records.values().stream()
            .filter(r -> r.getPatientId().equals(patientId))
            .collect(Collectors.toList());
    }
    
    public List<MedicalRecord> getRecordsByDoctor(String doctorName) {
        return records.values().stream()
            .filter(r -> r.getDoctorName().equals(doctorName))
            .collect(Collectors.toList());
    }
    
    public List<MedicalRecord> getRecordsByDateRange(LocalDateTime start, LocalDateTime end) {
        return records.values().stream()
            .filter(r -> r.getVisitDate().isAfter(start) && r.getVisitDate().isBefore(end))
            .collect(Collectors.toList());
    }
    
    public MedicalRecord updateRecord(String recordId, MedicalRecord updatedRecord) {
        MedicalRecord existing = records.get(recordId);
        if (existing == null) {
            throw new NoSuchElementException("Record not found: " + recordId);
        }
        
        updatedRecord.setRecordId(recordId);
        records.put(recordId, updatedRecord);
        return updatedRecord;
    }
    
    public boolean deleteRecord(String recordId) {
        return records.remove(recordId) != null;
    }
    
    public String encryptRecord(String recordId, boolean includeIntegrity) throws Exception {
        MedicalRecord record = records.get(recordId);
        if (record == null) {
            throw new NoSuchElementException("Record not found: " + recordId);
        }
        
        String json = gson.toJson(record);
        String encrypted = protectionService.protectData(json, includeIntegrity);
        
        record.setEncrypted(true);
        return encrypted;
    }
    
    public MedicalRecord decryptRecord(String encryptedData, boolean hasIntegrity) throws Exception {
        String json = protectionService.unprotectData(encryptedData, hasIntegrity);
        return gson.fromJson(json, MedicalRecord.class);
    }
    
    public String encryptSensitiveField(String field, String contextId) throws Exception {
        return protectionService.protectWithStaticIV(field, contextId);
    }
    
    public String exportRecordSecure(String recordId, String userId) throws Exception {
        MedicalRecord record = records.get(recordId);
        if (record == null) {
            throw new NoSuchElementException("Record not found: " + recordId);
        }
        
        String json = gson.toJson(record);
        return protectionService.protectData(json, true);
    }
    
    public String exportRecordFast(String recordId) throws Exception {
        MedicalRecord record = records.get(recordId);
        if (record == null) {
            throw new NoSuchElementException("Record not found: " + recordId);
        }
        
        String json = gson.toJson(record);
        return protectionService.protectData(json, false);
    }
    
    public MedicalRecord importRecord(String encryptedData, boolean hasIntegrity) throws Exception {
        MedicalRecord record = decryptRecord(encryptedData, hasIntegrity);
        records.put(record.getRecordId(), record);
        return record;
    }
    
    public int getRecordCount() {
        return records.size();
    }
    
    public int getEncryptedRecordCount() {
        return (int) records.values().stream()
            .filter(MedicalRecord::isEncrypted)
            .count();
    }
    
    public void clearAllRecords() {
        records.clear();
    }
}
