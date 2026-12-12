package io.conduit.repository;

import io.conduit.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    // Callers pass an already-lowercased email (see AuthService).
    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    // The api_key_hash column is UNIQUE, so this is one indexed lookup.
    Optional<User> findByApiKeyHash(String apiKeyHash);

    // SELECT ... FOR UPDATE: a second transaction asking for the same user row waits until
    // the first commits. Used so "count workflows, then insert" cannot race past the cap.
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> findByIdForUpdate(@Param("id") Long id);
}
