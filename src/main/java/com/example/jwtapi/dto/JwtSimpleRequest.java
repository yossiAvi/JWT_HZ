package com.example.jwtapi.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class JwtSimpleRequest {

    @NotBlank(message = "firstName is required")
    private String firstName;

    @NotBlank(message = "lastName is required")
    private String lastName;

    @NotBlank(message = "idNumber is required")
    private String idNumber;

    @NotBlank(message = "callerName is required")
    private String callerName;
}
