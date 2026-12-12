package io.conduit.repository;

import io.conduit.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    // Callers pass an already-lowercased email (see AuthService).
    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);
}
