package com.healthcare.api.config;

import com.healthcare.services.AuditService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class ServiceConfig {
    
    @Bean
    public AuditService auditService() {
        return new AuditService(10000);
    }
}
