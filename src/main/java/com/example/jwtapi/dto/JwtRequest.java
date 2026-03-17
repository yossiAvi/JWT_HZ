package com.example.jwtapi.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

import java.util.HashMap;
import java.util.Map;

/**
 * Request DTO for JWT generation.
 * Contains required fields (firstName, lastName, idNumber, secretKey)
 * plus any additional dynamic claims.
 */
@Data
public class JwtRequest {

    @NotBlank(message = "firstName is required")
    private String firstName;

    @NotBlank(message = "lastName is required")
    private String lastName;

    @NotBlank(message = "idNumber is required")
    private String idNumber;

    @NotBlank(message = "callerName is required")
    private String callerName;

    /**
     * Optional: expiration in seconds (default 3600 = 1 hour)
     */
    private long expirationSeconds = 3600;

    /**
     * Any additional fields sent in the request body become extra JWT claims.
     * Known fields above are handled explicitly; everything else lands here.
     */
    private Map<String, Object> additionalClaims = new HashMap<>();

    @JsonAnySetter
    public void setAdditionalClaim(String key, Object value) {
        // Ignore known fields that are already mapped
        if (!isKnownField(key)) {
            additionalClaims.put(key, value);
        }
    }

    private boolean isKnownField(String key) {
        return switch (key) {
            case "firstName", "lastName", "idNumber", "callerName", "expirationSeconds" -> true;
            default -> false;
        };
    }
}
