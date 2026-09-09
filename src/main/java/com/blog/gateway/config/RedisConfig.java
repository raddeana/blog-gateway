package com.blog.gateway.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;

/**
 * Reactive Redis template (String key/value) used by nonce store, token blacklist,
 * rate limiter, and secondary-auth cache.
 */
@Configuration
public class RedisConfig {

    /**
     * Create the shared reactive String Redis template.
     *
     * @param factory the auto-configured reactive Redis connection factory
     * @return a {@link ReactiveStringRedisTemplate} for String key/value operations
     */
    @Bean
    public ReactiveStringRedisTemplate reactiveStringRedisTemplate(
            ReactiveRedisConnectionFactory factory) {
        return new ReactiveStringRedisTemplate(factory);
    }
}
