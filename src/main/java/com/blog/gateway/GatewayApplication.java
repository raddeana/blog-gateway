package com.blog.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Blog Gateway entry point.
 *
 * <p>Provides JWT auth, proxy forwarding to downstream services, and a chain of
 * reactive security filters (encryption, anti-replay, anti-tamper, CSRF, etc.).
 */
@ConfigurationPropertiesScan(basePackages = "com.blog.gateway.config")
@SpringBootApplication
public class GatewayApplication {

    /**
     * Bootstrap the Spring Cloud Gateway application.
     *
     * @param args command-line arguments (e.g. {@code --spring.profiles.active=prod})
     */
    public static void main(String[] args) {
        SpringApplication.run(GatewayApplication.class, args);
    }
}
