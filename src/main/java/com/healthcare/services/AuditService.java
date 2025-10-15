package com.healthcare.services;

import com.healthcare.models.AuditLog;

import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.stream.Collectors;

public class AuditService {
    
    private final Queue<AuditLog> auditLogs;
    private final int maxLogSize;
    
    public AuditService() {
        this(10000);
    }
    
    public AuditService(int maxLogSize) {
        this.auditLogs = new ConcurrentLinkedQueue<>();
        this.maxLogSize = maxLogSize;
    }
    
    public void logAction(String userId, String userName, String action, 
                         String resourceType, String resourceId, String ipAddress) {
        AuditLog log = new AuditLog(userId, userName, action, resourceType, resourceId, ipAddress);
        addLog(log);
    }
    
    public void logAction(String userId, String userName, String action, 
                         String resourceType, String resourceId, String ipAddress,
                         String additionalInfo) {
        AuditLog log = new AuditLog(userId, userName, action, resourceType, resourceId, ipAddress);
        log.setAdditionalInfo(additionalInfo);
        addLog(log);
    }
    
    public void logFailedAction(String userId, String userName, String action, 
                               String resourceType, String resourceId, String ipAddress,
                               String failureReason) {
        AuditLog log = new AuditLog(userId, userName, action, resourceType, resourceId, ipAddress);
        log.setFailureReason(failureReason);
        addLog(log);
    }
    
    private void addLog(AuditLog log) {
        auditLogs.offer(log);
        
        while (auditLogs.size() > maxLogSize) {
            auditLogs.poll();
        }
    }
    
    public List<AuditLog> getAllLogs() {
        return new ArrayList<>(auditLogs);
    }
    
    public List<AuditLog> getLogsByUser(String userId) {
        return auditLogs.stream()
            .filter(log -> log.getUserId().equals(userId))
            .collect(Collectors.toList());
    }
    
    public List<AuditLog> getLogsByAction(String action) {
        return auditLogs.stream()
            .filter(log -> log.getAction().equals(action))
            .collect(Collectors.toList());
    }
    
    public List<AuditLog> getLogsByResource(String resourceType, String resourceId) {
        return auditLogs.stream()
            .filter(log -> log.getResourceType().equals(resourceType) && 
                          log.getResourceId().equals(resourceId))
            .collect(Collectors.toList());
    }
    
    public List<AuditLog> getLogsByDateRange(LocalDateTime start, LocalDateTime end) {
        return auditLogs.stream()
            .filter(log -> log.getTimestamp().isAfter(start) && 
                          log.getTimestamp().isBefore(end))
            .collect(Collectors.toList());
    }
    
    public List<AuditLog> getFailedActions() {
        return auditLogs.stream()
            .filter(log -> !log.isSuccessful())
            .collect(Collectors.toList());
    }
    
    public List<AuditLog> getLogsByIpAddress(String ipAddress) {
        return auditLogs.stream()
            .filter(log -> log.getIpAddress().equals(ipAddress))
            .collect(Collectors.toList());
    }
    
    public Map<String, Long> getActionStatistics() {
        return auditLogs.stream()
            .collect(Collectors.groupingBy(
                AuditLog::getAction,
                Collectors.counting()
            ));
    }
    
    public Map<String, Long> getUserActivityStatistics() {
        return auditLogs.stream()
            .collect(Collectors.groupingBy(
                AuditLog::getUserId,
                Collectors.counting()
            ));
    }
    
    public long getSuccessfulActionCount() {
        return auditLogs.stream()
            .filter(AuditLog::isSuccessful)
            .count();
    }
    
    public long getFailedActionCount() {
        return auditLogs.stream()
            .filter(log -> !log.isSuccessful())
            .count();
    }
    
    public int getTotalLogCount() {
        return auditLogs.size();
    }
    
    public void clearLogs() {
        auditLogs.clear();
    }
    
    public void printRecentLogs(int count) {
        List<AuditLog> recent = new ArrayList<>(auditLogs);
        int startIndex = Math.max(0, recent.size() - count);
        
        System.out.println("\n=== Recent Audit Logs ===");
        for (int i = startIndex; i < recent.size(); i++) {
            System.out.println(recent.get(i));
        }
    }
}
