package com.authsystem.authentication.dto;

public record AuthResponse(
        String message,
        String tokenType,
        String accessToken,
        long expiresIn,
        UserInfo user
) {
    public record UserInfo(Long id, String fullName, String email, String role) {}
}
