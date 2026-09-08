package com.blog.gateway.domain;

import com.blog.gateway.domain.entity.AuthUser;
import com.blog.gateway.domain.entity.User;
import com.blog.gateway.repository.UserRepository;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.Arrays;
import java.util.List;

/**
 * Reactive user lookup backed by MySQL via R2DBC.
 *
 * <p>Maps the {@link User} entity to the {@link AuthUser} domain record,
 * splitting the comma-separated permissions column into a list.
 */
@Component
public class UserStore {

    private final UserRepository userRepository;

    public UserStore(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public Mono<AuthUser> findByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Mono.empty();
        }
        return userRepository.findByUsername(username.trim())
                .map(this::toAuthUser);
    }

    private AuthUser toAuthUser(User u) {
        List<String> perms = u.getPermissions() == null || u.getPermissions().isBlank()
                ? List.of()
                : Arrays.stream(u.getPermissions().split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toList();
        // uid = username (consistent with JWT subject, allows refresh/secondary to
        // look up by username via findByUsername)
        return new AuthUser(u.getUsername(), u.getUsername(), u.getPassword(), perms);
    }
}
