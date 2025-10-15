package com.healthcare.models;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public class MedicalRecord implements Serializable {
    private static final long serialVersionUID = 1L;
    
    private String recordId;
    private String patientId;
    private LocalDateTime visitDate;
    private String diagnosis;
    private String symptoms;
    private String treatment;
    private String prescription;
    private String doctorName;
    private String doctorNotes;
    private List<String> labResults;
    private RecordStatus status;
    private LocalDateTime createdAt;
    private LocalDateTime lastModified;
    private boolean encrypted;
    
    public enum RecordStatus {
        ACTIVE,
        ARCHIVED,
        PENDING_REVIEW,
        AMENDED
    }
    
    public MedicalRecord() {
        this.recordId = UUID.randomUUID().toString();
        this.createdAt = LocalDateTime.now();
        this.lastModified = LocalDateTime.now();
        this.labResults = new ArrayList<>();
        this.status = RecordStatus.ACTIVE;
        this.encrypted = false;
    }
    
    public MedicalRecord(String patientId, LocalDateTime visitDate, String diagnosis,
                        String symptoms, String treatment, String prescription,
                        String doctorName, String doctorNotes) {
        this();
        this.patientId = patientId;
        this.visitDate = visitDate;
        this.diagnosis = diagnosis;
        this.symptoms = symptoms;
        this.treatment = treatment;
        this.prescription = prescription;
        this.doctorName = doctorName;
        this.doctorNotes = doctorNotes;
    }
    
    public String getRecordId() {
        return recordId;
    }
    
    public void setRecordId(String recordId) {
        this.recordId = recordId;
    }
    
    public String getPatientId() {
        return patientId;
    }
    
    public void setPatientId(String patientId) {
        this.patientId = patientId;
    }
    
    public LocalDateTime getVisitDate() {
        return visitDate;
    }
    
    public void setVisitDate(LocalDateTime visitDate) {
        this.visitDate = visitDate;
        this.lastModified = LocalDateTime.now();
    }
    
    public String getDiagnosis() {
        return diagnosis;
    }
    
    public void setDiagnosis(String diagnosis) {
        this.diagnosis = diagnosis;
        this.lastModified = LocalDateTime.now();
    }
    
    public String getSymptoms() {
        return symptoms;
    }
    
    public void setSymptoms(String symptoms) {
        this.symptoms = symptoms;
        this.lastModified = LocalDateTime.now();
    }
    
    public String getTreatment() {
        return treatment;
    }
    
    public void setTreatment(String treatment) {
        this.treatment = treatment;
        this.lastModified = LocalDateTime.now();
    }
    
    public String getPrescription() {
        return prescription;
    }
    
    public void setPrescription(String prescription) {
        this.prescription = prescription;
        this.lastModified = LocalDateTime.now();
    }
    
    public String getDoctorName() {
        return doctorName;
    }
    
    public void setDoctorName(String doctorName) {
        this.doctorName = doctorName;
        this.lastModified = LocalDateTime.now();
    }
    
    public String getDoctorNotes() {
        return doctorNotes;
    }
    
    public void setDoctorNotes(String doctorNotes) {
        this.doctorNotes = doctorNotes;
        this.lastModified = LocalDateTime.now();
    }
    
    public List<String> getLabResults() {
        return new ArrayList<>(labResults);
    }
    
    public void addLabResult(String labResult) {
        this.labResults.add(labResult);
        this.lastModified = LocalDateTime.now();
    }
    
    public RecordStatus getStatus() {
        return status;
    }
    
    public void setStatus(RecordStatus status) {
        this.status = status;
        this.lastModified = LocalDateTime.now();
    }
    
    public LocalDateTime getCreatedAt() {
        return createdAt;
    }
    
    public LocalDateTime getLastModified() {
        return lastModified;
    }
    
    public boolean isEncrypted() {
        return encrypted;
    }
    
    public void setEncrypted(boolean encrypted) {
        this.encrypted = encrypted;
    }
    
    @Override
    public String toString() {
        return "MedicalRecord{" +
                "recordId='" + recordId + '\'' +
                ", patientId='" + patientId + '\'' +
                ", visitDate=" + visitDate +
                ", diagnosis='" + diagnosis + '\'' +
                ", doctor='" + doctorName + '\'' +
                ", status=" + status +
                ", encrypted=" + encrypted +
                '}';
    }
}
