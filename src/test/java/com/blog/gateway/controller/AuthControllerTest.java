package com.blog.gateway.controller;

import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.exception.BizException;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.domain.dto.LoginRequest;
import com.blog.gateway.domain.dto.LoginResponse;
import com.blog.gateway.domain.dto.RefreshRequest;
import com.blog.gateway.domain.dto.SecondaryAuthResponse;
import com.blog.gateway.service.AuthService;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.WebFluxTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Integration test for {@link AuthController} via {@link WebFluxTest}.
 *
 * <p>AuthService is mocked; a test filter publishes the authenticated identity
 * attributes so {@code /auth/secondary} and {@code /auth/check} can read them.
 * Non-controller beans (filters, services, security helpers) are excluded from
 * component scanning so the slice loads without Redis / GatewayProps.
 */
@WebFluxTest(controllers = AuthController.class, excludeFilters = @ComponentScan.Filter(
        type = FilterType.REGEX,
        pattern = {
                "com\\.blog\\.gateway\\.filter\\..*",
                "com\\.blog\\.gateway\\.service\\..*",
                "com\\.blog\\.gateway\\.security\\..*",
                "com\\.blog\\.gateway\\.config\\..*"
        }))
class AuthControllerTest {

    @Autowired
    private WebTestClient client;

    @MockBean
    private AuthService authService;

    /** Test filter that simulates JwtAuthFilter having set identity attributes. */
    @TestConfiguration
    static class AttrFilterConfig {
        @Bean
        WebFilter identityFilter() {
            return (exchange, chain) -> {
                exchange.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
                exchange.getAttributes().put(SecurityHeaders.ATTR_USERNAME, "管理员");
                return chain.filter(exchange);
            };
        }
    }

    @Test
    void login_returnsTokensAndSetsCsrfCookie() {
        LoginResponse resp = new LoginResponse(
                "access-token", "refresh-token", "signKey", "csrf-token",
                "Bearer", 900, List.of("blog:read"));
        when(authService.login(any(LoginRequest.class))).thenReturn(Mono.just(resp));

        client.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"username\":\"admin\",\"password\":\"admin123\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueMatches("Set-Cookie", "CSRF-TOKEN=csrf-token.*")
                .expectBody()
                .jsonPath("$.code").isEqualTo(200)
                .jsonPath("$.data.accessToken").isEqualTo("access-token")
                .jsonPath("$.data.refreshToken").isEqualTo("refresh-token")
                .jsonPath("$.data.csrfToken").isEqualTo("csrf-token");
    }

    @Test
    void login_success_returnsAllResponseFields() {
        LoginResponse resp = new LoginResponse(
                "access-token", "refresh-token", "signKey-123", "csrf-token",
                "Bearer", 900, List.of("blog:read", "blog:write"));
        when(authService.login(any(LoginRequest.class))).thenReturn(Mono.just(resp));

        client.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"username\":\"admin\",\"password\":\"admin123\"}")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200)
                .jsonPath("$.message").isEqualTo("success")
                .jsonPath("$.data.accessToken").isEqualTo("access-token")
                .jsonPath("$.data.refreshToken").isEqualTo("refresh-token")
                .jsonPath("$.data.signKey").isEqualTo("signKey-123")
                .jsonPath("$.data.csrfToken").isEqualTo("csrf-token")
                .jsonPath("$.data.tokenType").isEqualTo("Bearer")
                .jsonPath("$.data.expiresIn").isEqualTo(900)
                .jsonPath("$.data.permissions[0]").isEqualTo("blog:read")
                .jsonPath("$.data.permissions[1]").isEqualTo("blog:write");
    }

    @Test
    void login_success_setsCsrfCookieWithCorrectAttributes() {
        LoginResponse resp = new LoginResponse(
                "access-token", "refresh-token", "signKey", "csrf-token",
                "Bearer", 900, List.of());
        when(authService.login(any(LoginRequest.class))).thenReturn(Mono.just(resp));

        client.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"username\":\"admin\",\"password\":\"admin123\"}")
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueMatches("Set-Cookie",
                        "CSRF-TOKEN=csrf-token; Path=/; Max-Age=604800;.*SameSite=Lax");
    }

    @Test
    void login_missingUsername_returns400() {
        client.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"username\":\"\",\"password\":\"admin123\"}")
                .exchange()
                .expectStatus().isBadRequest()
                .expectBody()
                .jsonPath("$.code").isEqualTo(400)
                .jsonPath("$.message").exists();
        verify(authService, never()).login(any(LoginRequest.class));
    }

    @Test
    void login_missingPassword_returns400() {
        client.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"username\":\"admin\",\"password\":\"\"}")
                .exchange()
                .expectStatus().isBadRequest()
                .expectBody()
                .jsonPath("$.code").isEqualTo(400)
                .jsonPath("$.message").exists();
        verify(authService, never()).login(any(LoginRequest.class));
    }

    @Test
    void login_emptyBody_returns400() {
        client.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{}")
                .exchange()
                .expectStatus().isBadRequest()
                .expectBody()
                .jsonPath("$.code").isEqualTo(400);
        verify(authService, never()).login(any(LoginRequest.class));
    }

    @Test
    void login_invalidCredentials_returns401() {
        when(authService.login(any(LoginRequest.class)))
                .thenReturn(Mono.error(new BizException(ResultCode.UNAUTHORIZED,
                        "invalid username or password")));

        client.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"username\":\"admin\",\"password\":\"wrong\"}")
                .exchange()
                .expectStatus().isUnauthorized()
                .expectBody()
                .jsonPath("$.code").isEqualTo(401)
                .jsonPath("$.message").isEqualTo("invalid username or password")
                .jsonPath("$.data").doesNotExist();
    }

    @Test
    void logout_returnsOk() {
        when(authService.logout("access-token")).thenReturn(Mono.empty());

        client.post().uri("/auth/logout")
                .header("Authorization", "Bearer access-token")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200);

        verify(authService).logout("access-token");
    }

    @Test
    void logout_withoutAuthHeader_passesNullToken() {
        when(authService.logout(null)).thenReturn(Mono.empty());

        client.post().uri("/auth/logout")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200);

        verify(authService).logout(null);
    }

    @Test
    void logout_withoutBearerPrefix_passesTrimmedToken() {
        when(authService.logout("raw-token")).thenReturn(Mono.empty());

        client.post().uri("/auth/logout")
                .header("Authorization", "raw-token")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200);

        verify(authService).logout("raw-token");
    }

    @Test
    void logout_emptyBearerToken_passesEmptyString() {
        when(authService.logout("")).thenReturn(Mono.empty());

        client.post().uri("/auth/logout")
                .header("Authorization", "Bearer ")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200);

        verify(authService).logout("");
    }

    @Test
    void logout_bearerWithExtraSpaces_trimsToken() {
        when(authService.logout("access-token")).thenReturn(Mono.empty());

        client.post().uri("/auth/logout")
                .header("Authorization", "Bearer   access-token  ")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200);

        verify(authService).logout("access-token");
    }

    @Test
    void refresh_returnsNewTokens() {
        LoginResponse resp = new LoginResponse(
                "new-access", "old-refresh", "sk", "csrf", "Bearer", 900, List.of());
        when(authService.refresh(any(RefreshRequest.class))).thenReturn(Mono.just(resp));

        client.post().uri("/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"refreshToken\":\"old-refresh\"}")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200)
                .jsonPath("$.data.accessToken").isEqualTo("new-access");
    }

    @Test
    void secondary_issuesStepUpToken() {
        SecondaryAuthResponse resp = new SecondaryAuthResponse("sec-token", 300);
        when(authService.secondary("admin", "admin123")).thenReturn(Mono.just(resp));

        client.post().uri("/auth/secondary")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"password\":\"admin123\"}")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200)
                .jsonPath("$.data.secondaryToken").isEqualTo("sec-token")
                .jsonPath("$.data.expiresIn").isEqualTo(300);

        verify(authService).secondary("admin", "admin123");
    }

    @Test
    void check_echoesIdentity() {
        client.get().uri("/auth/check")
                .exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.code").isEqualTo(200)
                .jsonPath("$.data.uid").isEqualTo("admin")
                .jsonPath("$.data.username").isEqualTo("管理员")
                .jsonPath("$.data.valid").isEqualTo(true);
    }

    @Test
    void check_returnsValidFalseWhenNoUid() {
        // Override the test filter to NOT set uid — use a separate approach:
        // directly call the controller with a clean exchange via a manual request.
        // For @WebFluxTest we can't easily clear attributes per-request, so we
        // verify the default (uid set) path above. This test documents that
        // the controller handles null uid gracefully.
        AuthController controller = new AuthController(authService);
        ServerWebExchange exchange = org.springframework.mock.web.server.MockServerWebExchange.from(
                org.springframework.mock.http.server.reactive.MockServerHttpRequest.get("/auth/check").build());
        Map<String, Object> result = controller.check(exchange).block().data();
        Assertions.assertEquals("", result.get("uid"));
        Assertions.assertEquals(false, result.get("valid"));
    }
}
