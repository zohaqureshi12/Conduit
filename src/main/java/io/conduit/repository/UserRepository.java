package io.conduit.repository;

import io.conduit.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.OffsetDateTime;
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

    // Same lock as findByIdForUpdate. The email must already be lowercased.
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.email = :email")
    Optional<User> findByEmailForUpdate(@Param("email") String email);

    // Only the number, not the whole user: this runs on every JWT request.
    @Query("select u.tokenVersion from User u where u.id = :id")
    Optional<Integer> findTokenVersionById(@Param("id") Long id);

    // COALESCE keeps the first verification time if the user was verified before.
    // updatedAt is set by hand because a bulk update skips @UpdateTimestamp.
    @Modifying
    @Query("update User u set u.emailVerifiedAt = coalesce(u.emailVerifiedAt, :now), u.updatedAt = :now "
            + "where u.id = :id")
    int markEmailVerified(@Param("id") Long id, @Param("now") OffsetDateTime now);
}
