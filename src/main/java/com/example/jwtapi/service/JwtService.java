package com.example.jwtapi.service;

import com.example.jwtapi.config.JwtClientConfig;
import com.example.jwtapi.dto.JwtDecodeRequest;
import com.example.jwtapi.dto.JwtRequest;
import com.example.jwtapi.dto.JwtSimpleRequest;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Slf4j
@Service
@RequiredArgsConstructor
public class JwtService {

    private final JwtClientConfig clientConfig;

    /**
     * Generates a JWT signed with HS256 for a full request.
     * All fields in the request (except callerName) are embedded as claims in the token.
     * Token expiration is determined by the expirationSeconds field in the request.
     *
     * @param request request containing firstName, lastName, idNumber, callerName,
     *                expiration time, and any additional dynamic claims
     * @return signed JWT string
     * @throws IllegalArgumentException if the callerName is not registered
     */
    public String generateToken(JwtRequest request) {
        SecretKey signingKey = buildSigningKey(resolveSecretKey(request.getCallerName()));

        Map<String, Object> claims = buildClaims(request);

        long nowMillis = System.currentTimeMillis();
        long expiryMillis = nowMillis + (request.getExpirationSeconds() * 1000L);

        String token = Jwts.builder()
                .claims(claims)
                .issuedAt(new Date(nowMillis))
                .expiration(new Date(expiryMillis))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
        log.debug("Token generated - callerName={}, expirationSeconds={}", request.getCallerName(), request.getExpirationSeconds());
        return token;
    }

    /**
     * Generates a simple JWT containing only firstName, lastName, and idNumber.
     * Fixed expiration of one hour. No support for additional dynamic fields.
     *
     * @param request request containing firstName, lastName, idNumber, and callerName
     * @return signed JWT string
     */
    public String generateSimpleToken(JwtSimpleRequest request) {
        SecretKey signingKey = buildSigningKey(resolveSecretKey(request.getCallerName()));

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
     * Verifies the signature against the secret key of the given callerName.
     * Throws an exception if the token is invalid, expired, or the callerName is unknown.
     *
     * @param request request containing the token and callerName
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
     * Resolves the secret key for the given caller name from the configuration.
     *
     * @param callerName the name of the calling site (e.g. "ASHMORET")
     * @return the secret key string
     * @throws IllegalArgumentException if the caller name is not registered
     */
    private String resolveSecretKey(String callerName) {
        String secret = clientConfig.getClientSecrets().get(callerName);
        if (secret == null || secret.isBlank()) {
            log.warn("Unknown callerName attempted: {}", callerName);
            throw new IllegalArgumentException("Unknown caller: " + callerName);
        }
        return secret;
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
