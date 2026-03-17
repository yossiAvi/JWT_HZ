package com.example.jwtapi.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;

/**
 * Loads the mapping of caller names to their JWT secret keys from application.properties.
 * Example property: jwt.client-secrets.ASHMORET=my-secret-key
 */
@Component
@ConfigurationProperties(prefix = "jwt")
public class JwtClientConfig {

    private Map<String, String> clientSecrets = new HashMap<>();

    public Map<String, String> getClientSecrets() {
        return clientSecrets;
    }

    public void setClientSecrets(Map<String, String> clientSecrets) {
        this.clientSecrets = clientSecrets;
    }
}
