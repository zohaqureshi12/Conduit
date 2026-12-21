package io.conduit.repository;

import io.conduit.entity.TokenPurpose;
import io.conduit.entity.UserToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.OffsetDateTime;
import java.util.Optional;

@Repository
public interface UserTokenRepository extends JpaRepository<UserToken, Long> {

    // Checks and uses up the token in ONE statement, so two parallel requests cannot both succeed: the
    // second waits for the first one's row lock, then Postgres re-checks "used_at IS NULL" and finds no row.
    // Native because RETURNING is Postgres-only. No @Modifying: that would allow only an update count
    // as the result, and we need the user id. Must run inside a transaction.
    @Query(nativeQuery = true, value = """
            UPDATE user_tokens SET used_at = :now
            WHERE token_hash = :hash AND purpose = :purpose
              AND used_at IS NULL AND expires_at > :now
            RETURNING user_id
            """)
    Optional<Long> consumeByPurposeName(@Param("hash") String hash, @Param("purpose") String purpose,
                                        @Param("now") OffsetDateTime now);

    // A native query does not know that TokenPurpose is stored by name, so the name is passed explicitly.
    // Returns the user id, or empty if the token is unknown, used, expired or meant for something else.
    default Optional<Long> consume(String hash, TokenPurpose purpose, OffsetDateTime now) {
        return consumeByPurposeName(hash, purpose.name(), now);
    }

    // Whose token is this? Takes no lock and does not check whether the token may still be used.
    @Query("select t.user.id from UserToken t where t.tokenHash = :hash and t.purpose = :purpose")
    Optional<Long> findUserId(@Param("hash") String hash, @Param("purpose") TokenPurpose purpose);

    // Used tokens stay, as a record of when they were used.
    // Always limited to one purpose: PasswordService and EmailVerificationService lock rows in opposite
    // order, and only avoid deadlocks because they never touch each other's tokens.
    @Modifying
    @Query("delete from UserToken t where t.user.id = :userId "
            + "and t.purpose = :purpose and t.usedAt is null")
    int deleteUnused(@Param("userId") Long userId, @Param("purpose") TokenPurpose purpose);
}
