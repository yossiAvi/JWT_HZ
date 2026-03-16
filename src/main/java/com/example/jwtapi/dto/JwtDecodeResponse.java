package com.example.jwtapi.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

import java.util.Map;

@Data
@AllArgsConstructor
public class JwtDecodeResponse {
    private Map<String, Object> claims;
    private boolean valid;
}
