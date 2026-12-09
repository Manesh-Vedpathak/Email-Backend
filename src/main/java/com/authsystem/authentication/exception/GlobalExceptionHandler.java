package com.authsystem.authentication.exception;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log =
            LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(
            MethodArgumentNotValidException ex) {

        Map<String, String> errors =
                ex.getBindingResult()
                .getFieldErrors()
                .stream()
                .collect(Collectors.toMap(
                    FieldError::getField,
                    error -> error.getDefaultMessage() == null
                            ? "Invalid value"
                            : error.getDefaultMessage(),
                    (first, second) -> first,
                    LinkedHashMap::new
                ));

        return build(
            HttpStatus.BAD_REQUEST,
            "Validation failed",
            errors
        );
    }

    @ExceptionHandler(BadCredentialsException.class)
    public ResponseEntity<Map<String, Object>> handleBadCredentials(
            BadCredentialsException ex) {

        return build(
            HttpStatus.UNAUTHORIZED,
            "Invalid email or password",
            null
        );
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, Object>> handleStatus(
            ResponseStatusException ex) {

        HttpStatus status =
                HttpStatus.valueOf(ex.getStatusCode().value());

        return build(
            status,
            ex.getReason() == null
                    ? "Request failed"
                    : ex.getReason(),
            null
        );
    }

    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<Map<String, Object>> handleDatabase(
            DataAccessException ex) {

        log.error(
            "Database operation failed while processing an API request",
            ex
        );

        return build(
            HttpStatus.SERVICE_UNAVAILABLE,
            "A database operation failed. Please try again later.",
            null
        );
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleOther(
            Exception ex) {

        log.error(
            "Unhandled application exception",
            ex
        );

        return build(
            HttpStatus.INTERNAL_SERVER_ERROR,
            "An unexpected server error occurred. Please try again later.",
            null
        );
    }

    private ResponseEntity<Map<String, Object>> build(
            HttpStatus status,
            String message,
            Object details) {

        Map<String, Object> body =
                new LinkedHashMap<>();

        body.put("timestamp", LocalDateTime.now());
        body.put("status", status.value());
        body.put("error", status.getReasonPhrase());
        body.put("message", message);

        if (details != null) {
            body.put("details", details);
        }

        return ResponseEntity
                .status(status)
                .body(body);
    }
}