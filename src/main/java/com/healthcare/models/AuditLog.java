package com.healthcare.models;

import java.time.LocalDateTime;
import java.util.UUID;

public class AuditLog {
    private String logId;
    private String userId;
    private String userName;
    private String action;
    private String resourceType;
    private String resourceId;
    private String ipAddress;
    private LocalDateTime timestamp;
    private boolean successful;
    private String failureReason;
    private String additionalInfo;
    
    public enum Action {
        CREATE,
        READ,
        UPDATE,
        DELETE,
        LOGIN,
        LOGOUT,
        DECRYPT,
        ENCRYPT,
        EXPORT,
        IMPORT
    }
    
    public AuditLog() {
        this.logId = UUID.randomUUID().toString();
        this.timestamp = LocalDateTime.now();
        this.successful = true;
    }
    
    public AuditLog(String userId, String userName, String action, 
                   String resourceType, String resourceId, String ipAddress) {
        this();
        this.userId = userId;
        this.userName = userName;
        this.action = action;
        this.resourceType = resourceType;
        this.resourceId = resourceId;
        this.ipAddress = ipAddress;
    }
    
    public String getLogId() {
        return logId;
    }
    
    public void setLogId(String logId) {
        this.logId = logId;
    }
    
    public String getUserId() {
        return userId;
    }
    
    public void setUserId(String userId) {
        this.userId = userId;
    }
    
    public String getUserName() {
        return userName;
    }
    
    public void setUserName(String userName) {
        this.userName = userName;
    }
    
    public String getAction() {
        return action;
    }
    
    public void setAction(String action) {
        this.action = action;
    }
    
    public String getResourceType() {
        return resourceType;
    }
    
    public void setResourceType(String resourceType) {
        this.resourceType = resourceType;
    }
    
    public String getResourceId() {
        return resourceId;
    }
    
    public void setResourceId(String resourceId) {
        this.resourceId = resourceId;
    }
    
    public String getIpAddress() {
        return ipAddress;
    }
    
    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }
    
    public LocalDateTime getTimestamp() {
        return timestamp;
    }
    
    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }
    
    public boolean isSuccessful() {
        return successful;
    }
    
    public void setSuccessful(boolean successful) {
        this.successful = successful;
    }
    
    public String getFailureReason() {
        return failureReason;
    }
    
    public void setFailureReason(String failureReason) {
        this.failureReason = failureReason;
        this.successful = false;
    }
    
    public String getAdditionalInfo() {
        return additionalInfo;
    }
    
    public void setAdditionalInfo(String additionalInfo) {
        this.additionalInfo = additionalInfo;
    }
    
    @Override
    public String toString() {
        return String.format("[%s] %s %s %s/%s by %s (%s) - %s",
            timestamp,
            successful ? "SUCCESS" : "FAILURE",
            action,
            resourceType,
            resourceId,
            userName,
            ipAddress,
            successful ? "OK" : failureReason
        );
    }
}
