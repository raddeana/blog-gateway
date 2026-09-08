import com.sun.net.httpserver.HttpServer;

/**
 * Mock downstream service for the standalone smoke test (src/test/scripts/smoke.ps1).
 * Echoes path/query as JSON on 127.0.0.1:9001.
 *
 * Usage:
 *   javac MockUpstream.java
 *   java MockUpstream
 *
 * Note: the CI regression suite (GatewaySecurityIntegrationTest) embeds its own
 * mock upstream; this class is only for manual/ad-hoc testing.
 */
public class MockUpstream {
    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 9001), 0);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getQuery();
            String body = "{\"service\":\"mock-blog\",\"path\":\"" + path + "\",\"query\":\"" + query + "\"}";
            byte[] bytes = body.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.getResponseBody().close();
        });
        server.start();
        System.out.println("MockUpstream listening on 9001");
    }
}
