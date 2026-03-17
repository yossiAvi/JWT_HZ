package com.example.jwtapi.controller;

import com.example.jwtapi.dto.JwtDecodeRequest;
import com.example.jwtapi.dto.JwtDecodeResponse;
import com.example.jwtapi.dto.JwtRequest;
import com.example.jwtapi.dto.JwtResponse;
import com.example.jwtapi.dto.JwtSimpleRequest;
import com.example.jwtapi.service.JwtService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@Slf4j
@RestController
@RequestMapping("/api/jwt")
@RequiredArgsConstructor
public class JwtController {

    private final JwtService jwtService;

    /**
     * Generates a JWT with dynamic claims.
     * Accepts firstName, lastName, idNumber, secretKey, optional expiration time,
     * and any additional fields which are automatically added as claims in the token.
     *
     * @param request request body
     * @return token, token type, and expiration in seconds
     */
    @PostMapping("/generate")
    public ResponseEntity<JwtResponse> generateToken(@Valid @RequestBody JwtRequest request) {
        log.info("Generate token request - callerName={}, expirationSeconds={}", request.getCallerName(), request.getExpirationSeconds());
        String token = jwtService.generateToken(request);
        return ResponseEntity.ok(new JwtResponse(token, request.getExpirationSeconds()));
    }

    /**
     * Generates a simple JWT containing only firstName, lastName, and idNumber.
     * Fixed expiration of one hour. No support for additional dynamic fields.
     *
     * @param request request body
     * @return token, token type, and expiration in seconds
     */
    @PostMapping("/generate/simple")
    public ResponseEntity<JwtResponse> generateSimpleToken(@Valid @RequestBody JwtSimpleRequest request) {
        log.info("Generate simple token request - callerName={}", request.getCallerName());
        String token = jwtService.generateSimpleToken(request);
        return ResponseEntity.ok(new JwtResponse(token, 3600));
    }

    /**
     * Decodes and validates an existing JWT.
     * Returns all claims inside the token if the signature is valid.
     * Returns an error if the token is expired or the secret key is incorrect.
     *
     * @param request request body containing the token and secretKey
     * @return map of claims and a flag indicating the token is valid
     */
    @PostMapping("/decode")
    public ResponseEntity<JwtDecodeResponse> decodeToken(@Valid @RequestBody JwtDecodeRequest request) {
        log.info("Decode token request");
        Map<String, Object> claims = jwtService.decodeToken(request);
        return ResponseEntity.ok(new JwtDecodeResponse(claims, true));
    }
}
