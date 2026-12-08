package com.authsystem.authentication.repository;

import com.authsystem.authentication.entity.PasswordResetGrant;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface PasswordResetGrantRepository extends JpaRepository<PasswordResetGrant, Long> {
    Optional<PasswordResetGrant> findByTokenHash(String tokenHash);
}
