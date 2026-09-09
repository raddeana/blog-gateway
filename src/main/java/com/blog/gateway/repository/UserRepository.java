package com.blog.gateway.repository;

import com.blog.gateway.domain.entity.User;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Mono;

/**
 * Reactive R2DBC repository for {@link User}.
 */
public interface UserRepository extends ReactiveCrudRepository<User, Long> {

    /**
     * Find a user by their login name.
     *
     * @param username the unique login name
     * @return the matching user, or an empty {@code Mono} if none exists
     */
    Mono<User> findByUsername(String username);
}
