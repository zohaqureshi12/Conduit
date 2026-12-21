package io.conduit.support;

import io.conduit.entity.User;
import io.conduit.repository.UserRepository;

import java.time.OffsetDateTime;

// Marks a user's email as verified without sending or reading an email.
public final class TestUsers {

    private TestUsers() {
    }

    // Through the entity, not plain SQL: in a @Transactional test the request shares the test's Hibernate
    // session, which would keep returning the User it already holds, with emailVerifiedAt still null.
    public static void markVerified(UserRepository userRepository, User user) {
        user.setEmailVerifiedAt(OffsetDateTime.now());
        userRepository.saveAndFlush(user);
    }
}
