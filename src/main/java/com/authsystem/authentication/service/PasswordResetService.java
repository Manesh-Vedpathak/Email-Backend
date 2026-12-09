package com.authsystem.authentication.service;

import com.authsystem.authentication.dto.ForgotPasswordRequest;
import com.authsystem.authentication.dto.ResetPasswordRequest;
import com.authsystem.authentication.dto.VerifyOtpRequest;
import com.authsystem.authentication.entity.PasswordResetGrant;
import com.authsystem.authentication.entity.PasswordResetOtp;
import com.authsystem.authentication.repository.PasswordResetGrantRepository;
import com.authsystem.authentication.repository.PasswordResetOtpRepository;
import com.authsystem.authentication.repository.UserRepository;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

@Service
public class PasswordResetService {

    private static final Logger log =
            LoggerFactory.getLogger(PasswordResetService.class);

    private final UserRepository users;
    private final PasswordResetOtpRepository otps;
    private final PasswordResetGrantRepository grants;
    private final PasswordEncoder encoder;
    private final JavaMailSender mailSender;
    private final CaptchaService captchaService;

    private final SecureRandom random = new SecureRandom();

    @Value("${spring.mail.username:}")
    private String fromEmail;

    @Value("${app.otp.expiration-minutes:5}")
    private long otpMinutes;

    @Value("${app.otp.resend-cooldown-seconds:60}")
    private long cooldownSeconds;

    @Value("${app.otp.max-attempts:5}")
    private int maxAttempts;

    @Value("${app.password-reset.expiration-minutes:10}")
    private long resetMinutes;

    public PasswordResetService(
            UserRepository users,
            PasswordResetOtpRepository otps,
            PasswordResetGrantRepository grants,
            PasswordEncoder encoder,
            JavaMailSender mailSender,
            CaptchaService captchaService) {

        this.users = users;
        this.otps = otps;
        this.grants = grants;
        this.encoder = encoder;
        this.mailSender = mailSender;
        this.captchaService = captchaService;
    }

    public Map<String, String> captcha() {
        return captchaService.createChallenge();
    }

    // Send Forgot Password OTP
    @Transactional
    public Map<String, String> sendOtp(
            ForgotPasswordRequest request) {

        String email = normalize(request.email());

        var userOptional = users.findByEmail(email);

        // Do not disclose whether an account exists.
        if (userOptional.isEmpty()) {
            return Map.of(
                "message",
                "If the account exists, a verification code has been sent."
            );
        }

        if (fromEmail == null || fromEmail.isBlank()) {

            log.error(
                "Password reset email is not configured: MAIL_USERNAME is empty"
            );

            throw new ResponseStatusException(
                HttpStatus.SERVICE_UNAVAILABLE,
                "Email service is not configured. Please contact support."
            );
        }

        LocalDateTime now = LocalDateTime.now();

        var latest =
                otps.findTopByEmailOrderByCreatedAtDesc(email);

        if (latest.isPresent()
                && latest.get()
                .getCreatedAt()
                .plusSeconds(cooldownSeconds)
                .isAfter(now)) {

            throw new ResponseStatusException(
                HttpStatus.TOO_MANY_REQUESTS,
                "Please wait before requesting another OTP"
            );
        }

        String otp = String.format(
            "%06d",
            random.nextInt(1_000_000)
        );

        PasswordResetOtp record = new PasswordResetOtp();

        record.setEmail(email);
        record.setOtpHash(encoder.encode(otp));
        record.setCreatedAt(now);
        record.setExpiresAt(
            now.plusMinutes(otpMinutes)
        );

        // Check database operation before SMTP delivery.
        otps.saveAndFlush(record);

        SimpleMailMessage message =
                new SimpleMailMessage();

        message.setFrom(fromEmail.trim());
        message.setTo(email);

        message.setSubject(
            "Your password reset verification code"
        );

        message.setText(
            "Your password reset OTP is: " + otp
            + "\n\nThis code expires in "
            + otpMinutes
            + " minutes. Do not share this code with anyone."
        );

        try {

            mailSender.send(message);

        } catch (MailException ex) {

            log.error(
                "SMTP delivery failed while sending a password-reset OTP",
                ex
            );

            throw new ResponseStatusException(
                HttpStatus.SERVICE_UNAVAILABLE,
                "Unable to send the verification email right now. Please try again later."
            );
        }

        log.info(
            "Password-reset OTP email accepted by the configured mail server"
        );

        return Map.of(
            "message",
            "If the account exists, a verification code has been sent."
        );
    }

    // Verify OTP
    public Map<String, String> verifyOtp(
            VerifyOtpRequest request) {

        if (!captchaService.consume(
                request.captchaId(),
                request.captchaText())) {

            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "CAPTCHA is invalid or expired. Please refresh it."
            );
        }

        String email = normalize(request.email());

        PasswordResetOtp otp =
                otps.findTopByEmailOrderByCreatedAtDesc(email)
                .orElseThrow(() ->
                    new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Invalid or expired OTP"
                    )
                );

        if (otp.isUsed()
                || otp.isVerified()
                || otp.getExpiresAt()
                .isBefore(LocalDateTime.now())
                || otp.getAttempts() >= maxAttempts) {

            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Invalid or expired OTP"
            );
        }

        otp.setAttempts(otp.getAttempts() + 1);

        if (!encoder.matches(
                request.otp(),
                otp.getOtpHash())) {

            otps.save(otp);

            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Invalid or expired OTP"
            );
        }

        otp.setVerified(true);
        otp.setUsed(true);

        otps.save(otp);

        String rawToken =
                UUID.randomUUID() + "." + UUID.randomUUID();

        PasswordResetGrant grant =
                new PasswordResetGrant();

        grant.setEmail(email);
        grant.setTokenHash(sha256(rawToken));

        grant.setExpiresAt(
            LocalDateTime.now().plusMinutes(resetMinutes)
        );

        grants.save(grant);

        return Map.of(
            "message", "Email verified successfully",
            "resetToken", rawToken
        );
    }

    // Reset Password
    @Transactional
    public Map<String, String> resetPassword(
            ResetPasswordRequest request) {

        if (!request.newPassword().equals(
                request.confirmPassword())) {

            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "New password and confirm password do not match"
            );
        }

        PasswordResetGrant grant =
                grants.findByTokenHash(
                    sha256(request.resetToken())
                )
                .orElseThrow(() ->
                    new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Invalid or expired reset token"
                    )
                );

        if (grant.isUsed()
                || grant.getExpiresAt()
                .isBefore(LocalDateTime.now())) {

            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Invalid or expired reset token"
            );
        }

        var user = users.findByEmail(grant.getEmail())
                .orElseThrow(() ->
                    new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Unable to reset password"
                    )
                );

        user.setPassword(
            encoder.encode(request.newPassword())
        );

        users.save(user);

        grant.setUsed(true);
        grants.save(grant);

        return Map.of(
            "message",
            "Password reset successful. Please log in with your new password."
        );
    }

    private String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private String sha256(String value) {

        try {

            byte[] digest =
                    MessageDigest.getInstance("SHA-256")
                    .digest(
                        value.getBytes(StandardCharsets.UTF_8)
                    );

            return HexFormat.of().formatHex(digest);

        } catch (Exception ex) {

            throw new IllegalStateException(
                "Unable to hash reset token",
                ex
            );
        }
    }
}