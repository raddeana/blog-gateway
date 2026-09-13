package com.blog.gateway.security;

import com.blog.gateway.config.GatewayProps;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

/**
 * Unit tests for {@link JwtUtil}: token issuance, parsing and claim extraction.
 *
 * <p>Pure unit test — no Spring container, no Redis, no DB.
 */
class JwtUtilTest {

    private static final String SECRET = "zH3vK8qLm9TbRwYpA2cN6sFjU7xDgEoI0vB1hM5rP4=";
    private JwtUtil jwtUtil;

    @BeforeEach
    void setUp() {
        GatewayProps.Jwt jwt = new GatewayProps.Jwt(SECRET, 900, 604800, 300);
        GatewayProps props = new GatewayProps(jwt, null, null);
        jwtUtil = new JwtUtil(props);
    }

    @Test
    void issueAccess_shouldContainIdentityAndPerms() {
        String token = jwtUtil.issueAccess("admin", "管理员", List.of("blog:read", "blog:manage"));
        Claims claims = jwtUtil.parse(token);

        Assertions.assertEquals("admin", claims.getSubject());
        Assertions.assertEquals("管理员", claims.get("username", String.class));
        Assertions.assertEquals("access", JwtUtil.type(claims));
        Assertions.assertEquals(List.of("blog:read", "blog:manage"), JwtUtil.perms(claims));
        Assertions.assertNotNull(claims.getId());
        Assertions.assertTrue(claims.getExpiration().getTime() > System.currentTimeMillis());
    }

    @Test
    void issueRefresh_shouldBeTypeRefreshWithoutPerms() {
        String token = jwtUtil.issueRefresh("admin");
        Claims claims = jwtUtil.parse(token);

        Assertions.assertEquals("admin", claims.getSubject());
        Assertions.assertEquals("refresh", JwtUtil.type(claims));
        Assertions.assertEquals(List.of(), JwtUtil.perms(claims));
    }

    @Test
    void issueSecondary_shouldBeTypeSecondary() {
        String token = jwtUtil.issueSecondary("admin");
        Claims claims = jwtUtil.parse(token);

        Assertions.assertEquals("admin", claims.getSubject());
        Assertions.assertEquals("secondary", JwtUtil.type(claims));
    }

    @Test
    void parse_shouldRejectMalformedToken() {
        Assertions.assertThrows(JwtException.class, () -> jwtUtil.parse("not.a.jwt"));
    }

    @Test
    void parse_shouldRejectTokenSignedWithDifferentKey() {
        GatewayProps.Jwt otherJwt = new GatewayProps.Jwt("a-different-secret-at-least-32-bytes-long!!", 900, 604800, 300);
        JwtUtil other = new JwtUtil(new GatewayProps(otherJwt, null, null));
        String token = other.issueAccess("admin", "管理员", List.of());

        Assertions.assertThrows(JwtException.class, () -> jwtUtil.parse(token));
    }

    @Test
    void perms_shouldReturnEmptyListWhenAbsent() {
        String token = jwtUtil.issueRefresh("admin"); // refresh token has no perms claim
        Claims claims = jwtUtil.parse(token);

        Assertions.assertEquals(List.of(), JwtUtil.perms(claims));
    }

    @Test
    void type_shouldDefaultToAccessWhenAbsent() {
        Claims empty = io.jsonwebtoken.Jwts.claims().build();
        Assertions.assertEquals("access", JwtUtil.type(empty));
    }
}
