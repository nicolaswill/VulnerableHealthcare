package com.healthcare.api.dto;

public class EncryptionRequest {
    private String data;
    private String contextId;
    private boolean includeIntegrity;
    private String algorithm;
    
    public EncryptionRequest() {}
    
    public String getData() {
        return data;
    }
    
    public void setData(String data) {
        this.data = data;
    }
    
    public String getContextId() {
        return contextId;
    }
    
    public void setContextId(String contextId) {
        this.contextId = contextId;
    }
    
    public boolean isIncludeIntegrity() {
        return includeIntegrity;
    }
    
    public void setIncludeIntegrity(boolean includeIntegrity) {
        this.includeIntegrity = includeIntegrity;
    }
    
    public String getAlgorithm() {
        return algorithm;
    }
    
    public void setAlgorithm(String algorithm) {
        this.algorithm = algorithm;
    }
}
