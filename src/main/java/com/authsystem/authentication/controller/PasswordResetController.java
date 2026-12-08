package com.authsystem.authentication.controller;

import com.authsystem.authentication.dto.ForgotPasswordRequest;
import com.authsystem.authentication.dto.ResetPasswordRequest;
import com.authsystem.authentication.dto.VerifyOtpRequest;
import com.authsystem.authentication.service.PasswordResetService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class PasswordResetController {
    private final PasswordResetService service;
    public PasswordResetController(PasswordResetService service) { this.service = service; }

    @GetMapping("/captcha")
    public ResponseEntity<Map<String, String>> captcha() {
        return ResponseEntity.ok(service.captcha());
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<Map<String, String>> forgot(@Valid @RequestBody ForgotPasswordRequest request) {
        return ResponseEntity.ok(service.sendOtp(request));
    }

    @PostMapping("/resend-otp")
    public ResponseEntity<Map<String, String>> resend(@Valid @RequestBody ForgotPasswordRequest request) {
        return ResponseEntity.ok(service.sendOtp(request));
    }

    @PostMapping("/verify-otp")
    public ResponseEntity<Map<String, String>> verify(@Valid @RequestBody VerifyOtpRequest request) {
        return ResponseEntity.ok(service.verifyOtp(request));
    }

    @PostMapping("/reset-password")
    public ResponseEntity<Map<String, String>> reset(@Valid @RequestBody ResetPasswordRequest request) {
        return ResponseEntity.ok(service.resetPassword(request));
    }
}
