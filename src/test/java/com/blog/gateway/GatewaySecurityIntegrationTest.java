package com.blog.gateway;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.reactive.function.client.WebClient;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

/**
 * End-to-end security integration test: boots the real gateway on a random port
 * with an embedded mock upstream, and exercises the full filter chain:
 * login, JWT auth, anti-replay, permission, illegal chars, secondary auth,
 * anti-tamper signature, response encryption, refresh, logout blacklist.
 *
 * <p>Requires a local Redis on 127.0.0.1:6379 (tests are skipped otherwise).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class GatewaySecurityIntegrationTest {

    private static final String MASTER_SIGN_SECRET = "gateway-default-sign-secret-change-me";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** Embedded mock upstream, started in static init (before the Spring context). */
    private static final HttpServer MOCK;
    private static final String MOCK_URI;

    static {
        try {
            MOCK = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            MOCK.createContext("/", exchange -> {
                String path = exchange.getRequestURI().getPath();
                String query = exchange.getRequestURI().getQuery();
                byte[] body = ("{\"service\":\"mock-blog\",\"path\":\"" + path
                        + "\",\"query\":\"" + query + "\"}").getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.getResponseBody().close();
            });
            MOCK.start();
            MOCK_URI = "http://127.0.0.1:" + MOCK.getAddress().getPort();
        } catch (IOException e) {
            throw new IllegalStateException("failed to start mock upstream", e);
        }
    }

    @DynamicPropertySource
    static void overrideRoutes(DynamicPropertyRegistry registry) {
        // Disable Nacos discovery for tests — no Nacos server available in CI/local test runs
        registry.add("spring.cloud.nacos.discovery.enabled", () -> "false");

        // Use H2 R2DBC in-memory DB (MySQL mode) for integration tests — no external MySQL needed
        registry.add("spring.r2dbc.url", () -> "r2dbc:h2:mem:///blog_gateway_test;MODE=MySQL;DB_CLOSE_DELAY=-1");
        registry.add("spring.r2dbc.username", () -> "sa");
        registry.add("spring.r2dbc.password", () -> "");
        registry.add("spring.sql.init.mode", () -> "always");

        registry.add("spring.cloud.gateway.routes[0].id", () -> "blog-service");
        registry.add("spring.cloud.gateway.routes[0].uri", () -> MOCK_URI);
        registry.add("spring.cloud.gateway.routes[0].predicates[0]", () -> "Path=/api/blog/**");
        registry.add("spring.cloud.gateway.routes[1].id", () -> "blog-admin");
        registry.add("spring.cloud.gateway.routes[1].uri", () -> MOCK_URI);
        registry.add("spring.cloud.gateway.routes[1].predicates[0]", () -> "Path=/api/blog/admin/**");
        registry.add("spring.cloud.gateway.routes[2].id", () -> "user-service");
        registry.add("spring.cloud.gateway.routes[2].uri", () -> MOCK_URI);
        registry.add("spring.cloud.gateway.routes[2].predicates[0]", () -> "Path=/api/user/**");
    }

    @AfterAll
    void stopMock() {
        MOCK.stop(0);
    }

    // ---- shared state across ordered test methods ----
    private String base;
    private WebClient client;
    private String adminAccess;
    private String adminRefresh;
    private String adminCsrf;
    private String secondaryToken;

    @BeforeAll
    void setUp(@LocalServerPort int port) {
        assumeRedisAvailable();
        this.base = "http://127.0.0.1:" + port;
        this.client = WebClient.create();
    }

    private static void assumeRedisAvailable() {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", 6379), 1000);
        } catch (IOException e) {
            Assumptions.abort("local Redis on 127.0.0.1:6379 is required for this test");
        }
    }

    // ================================================================ helpers

    private record Resp(int status, String body) {}

    private Resp send(String method, String url, Map<String, String> headers, String bodyJson) {
        // URI.create avoids WebClient's template re-encoding of pre-encoded URLs
        WebClient.RequestBodySpec spec = client.method(HttpMethod.valueOf(method)).uri(URI.create(url));
        for (Map.Entry<String, String> e : headers.entrySet()) {
            spec = spec.header(e.getKey(), e.getValue());
        }
        WebClient.RequestHeadersSpec<?> finalSpec = (bodyJson != null)
                ? spec.contentType(MediaType.APPLICATION_JSON).bodyValue(bodyJson)
                : spec;
        return finalSpec.exchangeToMono(r -> r.bodyToMono(String.class)
                        .defaultIfEmpty("")
                        .map(b -> new Resp(r.statusCode().value(), b)))
                .block();
    }

    private JsonNode parse(String body) {
        try {
            return JSON.readTree(body);
        } catch (IOException e) {
            return null;
        }
    }

    private String nonce() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private String nowMs() {
        return String.valueOf(System.currentTimeMillis());
    }

    private String loginBody(String user, String pass) {
        return "{\"username\":\"" + user + "\",\"password\":\"" + pass + "\"}";
    }

    /** Per-user sign key derivation — mirrors SignatureUtil.deriveKey. */
    private byte[] derivedKeyRaw(String uid) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(MASTER_SIGN_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return mac.doFinal(uid.getBytes(StandardCharsets.UTF_8));
    }

    /** Request signature — mirrors SignatureUtil.sign. */
    private String sign(byte[] keyRaw, String method, String path, String ts, String nonce, String body) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] bodyBytes = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        StringBuilder hex = new StringBuilder();
        for (byte b : sha.digest(bodyBytes)) {
            hex.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        String sts = method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + hex;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(keyRaw, "HmacSHA256"));
        return Base64.getEncoder().encodeToString(mac.doFinal(sts.getBytes(StandardCharsets.UTF_8)));
    }

    // ================================================================ tests

    @Test
    @Order(1)
    void t01_loginReturnsTokens() {
        String nonce = nonce();
        Resp r = send("POST", base + "/auth/login",
                Map.of("X-Nonce", nonce, "X-Timestamp", nowMs()),
                loginBody("admin", "admin123"));
        JsonNode j = parse(r.body());
        Assertions.assertEquals(200, r.status(), r.body());
        Assertions.assertNotNull(j);
        Assertions.assertEquals(200, j.path("code").asInt());
        adminAccess = j.path("data").path("accessToken").asText();
        adminRefresh = j.path("data").path("refreshToken").asText();
        adminCsrf = j.path("data").path("csrfToken").asText();
        Assertions.assertFalse(adminAccess.isBlank());
        Assertions.assertFalse(j.path("data").path("signKey").asText().isBlank());
        Assertions.assertFalse(adminCsrf.isBlank());
    }

    @Test
    @Order(2)
    void t02_jwtCheckPasses() {
        Resp r = send("GET", base + "/auth/check",
                Map.of("Authorization", "Bearer " + adminAccess), null);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(200, r.status(), r.body());
        Assertions.assertTrue(j.path("data").path("valid").asBoolean());
        Assertions.assertEquals("admin", j.path("data").path("username").asText());
    }

    @Test
    @Order(3)
    void t03_replayedNonceRejected() {
        String sameNonce = nonce();
        String ts = nowMs();
        String body = loginBody("admin", "admin123");
        Resp first = send("POST", base + "/auth/login",
                Map.of("X-Nonce", sameNonce, "X-Timestamp", ts), body);
        Assertions.assertEquals(200, first.status(), first.body());
        Resp replay = send("POST", base + "/auth/login",
                Map.of("X-Nonce", sameNonce, "X-Timestamp", ts), body);
        JsonNode j = parse(replay.body());
        Assertions.assertEquals(403, replay.status());
        Assertions.assertEquals(4003, j.path("code").asInt());
    }

    @Test
    @Order(4)
    void t04_proxyForwardsToDownstream() {
        Resp login = send("POST", base + "/auth/login",
                Map.of("X-Nonce", nonce(), "X-Timestamp", nowMs()),
                loginBody("reader", "reader123"));
        String readerToken = parse(login.body()).path("data").path("accessToken").asText();
        Resp r = send("GET", base + "/api/blog/list",
                Map.of("Authorization", "Bearer " + readerToken), null);
        Assertions.assertEquals(200, r.status(), r.body());
        Assertions.assertTrue(r.body().contains("mock-blog"), "expected mock upstream body, got: " + r.body());
        Assertions.assertTrue(r.body().contains("/api/blog/list"));
    }

    @Test
    @Order(5)
    void t05_permissionDeniedWithoutRequiredPerm() {
        Resp login = send("POST", base + "/auth/login",
                Map.of("X-Nonce", nonce(), "X-Timestamp", nowMs()),
                loginBody("reader", "reader123"));
        String readerToken = parse(login.body()).path("data").path("accessToken").asText();
        Resp r = send("GET", base + "/api/user/me",
                Map.of("Authorization", "Bearer " + readerToken), null);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(403, r.status());
        Assertions.assertEquals(403, j.path("code").asInt());
    }

    @Test
    @Order(6)
    void t06_missingTokenUnauthorized() {
        Resp r = send("GET", base + "/api/blog/list", Map.of(), null);
        Assertions.assertEquals(401, r.status());
    }

    @Test
    @Order(7)
    void t07_illegalCharInQueryRejected() {
        Resp r = send("GET", base + "/api/blog/list?name=%3Cscript%3Ealert(1)%3C/script%3E",
                Map.of("Authorization", "Bearer " + adminAccess), null);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(400, r.status());
        Assertions.assertEquals(4001, j.path("code").asInt());
    }

    @Test
    @Order(8)
    void t08_adminRouteRequiresSecondaryToken() {
        Resp r = send("GET", base + "/api/blog/admin/list",
                Map.of("Authorization", "Bearer " + adminAccess), null);
        Assertions.assertEquals(403, r.status());
    }

    @Test
    @Order(9)
    void t09_secondaryPasswordIssuesShortToken() throws Exception {
        String body = "{\"password\":\"admin123\"}";
        String ts = nowMs();
        String n = nonce();
        String sig = sign(derivedKeyRaw("admin"), "POST", "/auth/secondary", ts, n, body);
        Resp r = send("POST", base + "/auth/secondary",
                Map.of("Authorization", "Bearer " + adminAccess,
                        "X-Nonce", n, "X-Timestamp", ts,
                        "X-CSRF-Token", adminCsrf,
                        "Cookie", "CSRF-TOKEN=" + adminCsrf,
                        "X-Signature", sig),
                body);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(200, r.status(), r.body());
        secondaryToken = j.path("data").path("secondaryToken").asText();
        Assertions.assertFalse(secondaryToken.isBlank());
    }

    @Test
    @Order(10)
    void t10_tamperedSignatureRejected() throws Exception {
        String body = "{\"password\":\"admin123\"}";
        Resp r = send("POST", base + "/auth/secondary",
                Map.of("Authorization", "Bearer " + adminAccess,
                        "X-Nonce", nonce(), "X-Timestamp", nowMs(),
                        "X-CSRF-Token", adminCsrf,
                        "Cookie", "CSRF-TOKEN=" + adminCsrf,
                        "X-Signature", "AAAAinvalidsignatureAAAA="),
                body);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(403, r.status());
        Assertions.assertEquals(4004, j.path("code").asInt());
    }

    @Test
    @Order(11)
    void t11_adminRouteWithSecondaryEncryptsResponse() {
        Resp r = send("GET", base + "/api/blog/admin/list",
                Map.of("Authorization", "Bearer " + adminAccess,
                        "X-Secondary-Token", secondaryToken), null);
        Assertions.assertEquals(200, r.status(), r.body());
        // response must be ciphertext (base64), never the plaintext mock JSON
        Assertions.assertFalse(r.body().contains("mock-blog"), "response leaked plaintext!");
        Assertions.assertTrue(r.body().matches("^[A-Za-z0-9+/]+={0,2}$") && r.body().length() > 16,
                "expected base64 ciphertext, got: " + r.body());
    }

    @Test
    @Order(12)
    void t12_refreshTokenExchangesForAccess() {
        String body = "{\"refreshToken\":\"" + adminRefresh + "\"}";
        Resp r = send("POST", base + "/auth/refresh",
                Map.of("X-Nonce", nonce(), "X-Timestamp", nowMs()), body);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(200, r.status(), r.body());
        Assertions.assertFalse(j.path("data").path("accessToken").asText().isBlank());
    }

    @Test
    @Order(13)
    void t13_logoutWritesBlacklist() throws Exception {
        String ts = nowMs();
        String n = nonce();
        String sig = sign(derivedKeyRaw("admin"), "POST", "/auth/logout", ts, n, null);
        Resp r = send("POST", base + "/auth/logout",
                Map.of("Authorization", "Bearer " + adminAccess,
                        "X-Nonce", n, "X-Timestamp", ts,
                        "X-CSRF-Token", adminCsrf,
                        "Cookie", "CSRF-TOKEN=" + adminCsrf,
                        "X-Signature", sig),
                null);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(200, r.status(), r.body());
        Assertions.assertEquals(200, j.path("code").asInt());
    }

    @Test
    @Order(14)
    void t14_revokedTokenRejectedAfterLogout() {
        Resp r = send("GET", base + "/auth/check",
                Map.of("Authorization", "Bearer " + adminAccess), null);
        JsonNode j = parse(r.body());
        Assertions.assertEquals(401, r.status());
        Assertions.assertEquals(4007, j.path("code").asInt());
    }
}
