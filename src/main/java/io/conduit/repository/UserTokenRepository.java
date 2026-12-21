package io.conduit.repository;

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
            WHERE token_hash = :hash AND purpose = 'VERIFY_EMAIL'
              AND used_at IS NULL AND expires_at > :now
            RETURNING user_id
            """)
    Optional<Long> consumeVerifyEmailToken(@Param("hash") String hash, @Param("now") OffsetDateTime now);

    // Used tokens stay, as a record of when the address was verified.
    @Modifying
    @Query("delete from UserToken t where t.user.id = :userId "
            + "and t.purpose = io.conduit.entity.TokenPurpose.VERIFY_EMAIL and t.usedAt is null")
    int deleteUnusedVerifyEmailTokens(@Param("userId") Long userId);
}
