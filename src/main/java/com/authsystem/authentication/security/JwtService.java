package com.authsystem.authentication.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;

import java.util.Date;

@Service
public class JwtService {

    private final SecretKey signingKey;
    private final long expirationMs;

    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            @Value("${app.jwt.expiration-ms}") long expirationMs
    ) {

        // Decode Base64 JWT secret
        byte[] keyBytes = Decoders.BASE64.decode(secret);

        // Validate minimum key length for HS256
        if (keyBytes.length < 32) {
            throw new IllegalArgumentException(
                "JWT_SECRET must contain at least 32 decoded bytes (256 bits)."
            );
        }

        this.signingKey = Keys.hmacShaKeyFor(keyBytes);
        this.expirationMs = expirationMs;
    }

    // Generate JWT Token
    public String generateToken(String email) {

        Date now = new Date();

        Date expiry = new Date(
            now.getTime() + expirationMs
        );

        return Jwts.builder()
                .subject(email)
                .issuedAt(now)
                .expiration(expiry)
                .signWith(signingKey)
                .compact();
    }

    // Extract Email from Token
    public String extractEmail(String token) {

        return parseClaims(token).getSubject();
    }

    // Validate JWT Token
    public boolean isTokenValid(
            String token,
            String expectedEmail
    ) {

        try {

            Claims claims = parseClaims(token);

            return expectedEmail.equals(claims.getSubject())
                    && claims.getExpiration() != null
                    && claims.getExpiration().after(new Date());

        } catch (Exception exception) {

            return false;
        }
    }

    // Get Token Expiration
    public long getExpirationMs() {

        return expirationMs;
    }

    // Parse JWT Claims
    private Claims parseClaims(String token) {

        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}