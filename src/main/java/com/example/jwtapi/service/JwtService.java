package com.example.jwtapi.service;

import com.example.jwtapi.dto.JwtDecodeRequest;
import com.example.jwtapi.dto.JwtRequest;
import com.example.jwtapi.dto.JwtSimpleRequest;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Service
public class JwtService {

    /**
     * Generates a JWT signed with HS256 for a full request.
     * All fields in the request (except secretKey) are embedded as claims in the token.
     * Token expiration is determined by the expirationSeconds field in the request.
     *
     * @param request request containing firstName, lastName, idNumber, secretKey,
     *                expiration time, and any additional dynamic claims
     * @return signed JWT string
     * @throws IllegalArgumentException if the secret key is empty
     */
    public String generateToken(JwtRequest request) {
        if (request.getSecretKey() == null || request.getSecretKey().isBlank()) {
            throw new IllegalArgumentException("Secret key must not be empty");
        }

        SecretKey signingKey = buildSigningKey(request.getSecretKey());

        Map<String, Object> claims = buildClaims(request);

        long nowMillis = System.currentTimeMillis();
        long expiryMillis = nowMillis + (request.getExpirationSeconds() * 1000L);

        return Jwts.builder()
                .claims(claims)
                .issuedAt(new Date(nowMillis))
                .expiration(new Date(expiryMillis))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Generates a JWT signed with HS256 for a simple request.
     * The token contains only three basic fields: firstName, lastName, and idNumber.
     * Token expiration is fixed at one hour (3600 seconds).
     *
     * @param request request containing firstName, lastName, idNumber, and secretKey
     * @return signed JWT string
     */
    public String generateSimpleToken(JwtSimpleRequest request) {
        SecretKey signingKey = buildSigningKey(request.getSecretKey());

        long nowMillis = System.currentTimeMillis();
        long expiryMillis = nowMillis + (3600 * 1000L);

        return Jwts.builder()
                .claim("firstName", request.getFirstName())
                .claim("lastName", request.getLastName())
                .claim("idNumber", request.getIdNumber())
                .issuedAt(new Date(nowMillis))
                .expiration(new Date(expiryMillis))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Decodes and validates an existing JWT.
     * Verifies the signature against the provided secret key and returns all claims found in the token.
     * Throws an exception if the token is invalid, expired, or the secret key is incorrect.
     *
     * @param request request containing the token and the secret key for verification
     * @return map of all claims extracted from the token
     * @throws io.jsonwebtoken.JwtException if the token is invalid or the secret key is incorrect
     */
    public Map<String, Object> decodeToken(JwtDecodeRequest request) {
        SecretKey signingKey = buildSigningKey(request.getSecretKey());

        Claims claims = Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(request.getToken())
                .getPayload();

        return new HashMap<>(claims);
    }

    /**
     * Builds the claims map for a full request.
     * Includes the fixed fields (firstName, lastName, idNumber) merged with any additional dynamic fields.
     *
     * @param request the original request
     * @return map of all claims
     */
    private Map<String, Object> buildClaims(JwtRequest request) {
        Map<String, Object> claims = new HashMap<>();

        claims.put("firstName", request.getFirstName());
        claims.put("lastName", request.getLastName());
        claims.put("idNumber", request.getIdNumber());

        if (request.getAdditionalClaims() != null) {
            claims.putAll(request.getAdditionalClaims());
        }

        return claims;
    }

    /**
     * Builds the signing key from the secret string.
     * If the key is shorter than 32 bytes (required for HS256), pads the remainder with zeros.
     *
     * @param secret the secret key string
     * @return HMAC SecretKey ready for signing
     */
    private SecretKey buildSigningKey(String secret) {
        byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < 32) {
            byte[] padded = new byte[32];
            System.arraycopy(keyBytes, 0, padded, 0, keyBytes.length);
            keyBytes = padded;
        }
        return Keys.hmacShaKeyFor(keyBytes);
    }
}
