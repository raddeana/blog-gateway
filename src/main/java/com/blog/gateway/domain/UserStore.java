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

    /**
     * @param userRepository reactive R2DBC user repository
     */
    public UserStore(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /**
     * Look up a user by login name and map it to the domain principal.
     *
     * <p>Disabled users ({@code status != 1}) are treated as not found so they
     * cannot authenticate; the caller receives the same "invalid username or
     * password" error as a genuinely unknown user (no information leak).
     *
     * @param username the login name (trimmed)
     * @return the matching {@link AuthUser}, or empty when not found / blank input / disabled
     */
    public Mono<AuthUser> findByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Mono.empty();
        }
        return userRepository.findByUsername(username.trim())
                .handle((user, sink) -> {
                    // 状态：1-正常，0-禁用（与 blog-user-services 约定一致）
                    if (user.getStatus() != null && user.getStatus() != 1) {
                        return;
                    }
                    sink.next(toAuthUser(user));
                });
    }

    /**
     * Map a persisted {@link User} entity to an {@link AuthUser}, splitting the
     * comma-separated permissions column into a list.
     *
     * @param u the R2DBC entity
     * @return the domain principal (uid is the username for JWT consistency)
     */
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
