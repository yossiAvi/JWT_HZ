package com.example.jwtapi.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class JwtDecodeRequest {

    @NotBlank(message = "token is required")
    private String token;

    @NotBlank(message = "callerName is required")
    private String callerName;
}
