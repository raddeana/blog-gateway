package com.blog.gateway.domain;

import com.blog.gateway.domain.entity.AuthUser;
import com.blog.gateway.domain.entity.User;
import com.blog.gateway.repository.UserRepository;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link UserStore}: user lookup, status filtering and
 * comma-separated permissions parsing.
 */
@ExtendWith(MockitoExtension.class)
class UserStoreTest {

    @Mock
    private UserRepository userRepository;

    private UserStore userStore;

    @BeforeEach
    void setUp() {
        userStore = new UserStore(userRepository);
    }

    @Test
    void findByUsername_shouldReturnEmptyWhenInputBlank() {
        StepVerifier.create(userStore.findByUsername(""))
                .verifyComplete();
        StepVerifier.create(userStore.findByUsername(null))
                .verifyComplete();
    }

    @Test
    void findByUsername_shouldReturnEmptyWhenUserNotFound() {
        when(userRepository.findByUsername("ghost")).thenReturn(Mono.empty());

        StepVerifier.create(userStore.findByUsername("ghost"))
                .verifyComplete();
        verify(userRepository).findByUsername("ghost");
    }

    @Test
    void findByUsername_shouldMapActiveUser() {
        User u = new User();
        u.setUsername("admin");
        u.setPassword("{noop}admin123");
        u.setStatus(1);
        u.setPermissions("blog:read,blog:manage");

        when(userRepository.findByUsername("admin")).thenReturn(Mono.just(u));

        StepVerifier.create(userStore.findByUsername("admin"))
                .assertNext(auth -> {
                    Assertions.assertEquals("admin", auth.uid());
                    Assertions.assertEquals("admin", auth.username());
                    Assertions.assertEquals("{noop}admin123", auth.encodedPassword());
                    Assertions.assertEquals(List.of("blog:read", "blog:manage"), auth.permissions());
                })
                .verifyComplete();
    }

    @Test
    void findByUsername_shouldRejectDisabledUser() {
        User u = new User();
        u.setUsername("banned");
        u.setPassword("{noop}x");
        u.setStatus(0);

        when(userRepository.findByUsername("banned")).thenReturn(Mono.just(u));

        StepVerifier.create(userStore.findByUsername("banned"))
                .verifyComplete(); // empty — disabled user treated as not found
    }

    @Test
    void findByUsername_shouldAllowUserWithNullStatus() {
        // status == null is treated as active (null-safe check)
        User u = new User();
        u.setUsername("legacy");
        u.setPassword("{noop}x");
        u.setStatus(null);
        u.setPermissions("blog:read");

        when(userRepository.findByUsername("legacy")).thenReturn(Mono.just(u));

        StepVerifier.create(userStore.findByUsername("legacy"))
                .assertNext(auth -> Assertions.assertEquals("legacy", auth.uid()))
                .verifyComplete();
    }

    @Test
    void findByUsername_shouldParseEmptyPermissionsAsEmptyList() {
        User u = new User();
        u.setUsername("noperm");
        u.setPassword("{noop}x");
        u.setStatus(1);
        u.setPermissions("");

        when(userRepository.findByUsername("noperm")).thenReturn(Mono.just(u));

        StepVerifier.create(userStore.findByUsername("noperm"))
                .assertNext(auth -> Assertions.assertEquals(List.of(), auth.permissions()))
                .verifyComplete();
    }

    @Test
    void findByUsername_shouldParseNullPermissionsAsEmptyList() {
        User u = new User();
        u.setUsername("noperm");
        u.setPassword("{noop}x");
        u.setStatus(1);
        u.setPermissions(null);

        when(userRepository.findByUsername("noperm")).thenReturn(Mono.just(u));

        StepVerifier.create(userStore.findByUsername("noperm"))
                .assertNext(auth -> Assertions.assertEquals(List.of(), auth.permissions()))
                .verifyComplete();
    }

    @Test
    void findByUsername_shouldTrimAndFilterPermissionTokens() {
        User u = new User();
        u.setUsername("u");
        u.setPassword("{noop}x");
        u.setStatus(1);
        u.setPermissions(" blog:read , , blog:manage ");

        when(userRepository.findByUsername("u")).thenReturn(Mono.just(u));

        StepVerifier.create(userStore.findByUsername("u"))
                .assertNext(auth -> Assertions.assertEquals(
                        List.of("blog:read", "blog:manage"), auth.permissions()))
                .verifyComplete();
    }

    @Test
    void findByUsername_shouldTrimInputUsername() {
        User u = new User();
        u.setUsername("admin");
        u.setStatus(1);
        u.setPassword("{noop}x");

        when(userRepository.findByUsername("admin")).thenReturn(Mono.just(u));

        StepVerifier.create(userStore.findByUsername("  admin  "))
                .assertNext(auth -> Assertions.assertEquals("admin", auth.uid()))
                .verifyComplete();
        verify(userRepository).findByUsername("admin");
    }
}
