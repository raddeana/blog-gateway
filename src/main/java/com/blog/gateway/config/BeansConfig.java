package com.blog.gateway.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.HashMap;
import java.util.Map;

/**
 * Misc shared beans: password encoder and (optionally) a route-rule lookup map.
 */
@Configuration
public class BeansConfig {

    /**
     * Delegating encoder supporting {@code {noop}} (demo plaintext) and
     * {@code {bcrypt}} (production) prefixed stored passwords.
     *
     * <p>Defaults to bcrypt for encoding; matching falls back to noop for
     * legacy/un-prefixed values so demo accounts ({@code {noop}...}) still work.
     *
     * @return the configured {@link PasswordEncoder}
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        String defaultId = "bcrypt";
        Map<String, PasswordEncoder> encoders = new HashMap<>();
        encoders.put(defaultId, new BCryptPasswordEncoder());
        encoders.put("noop", NoOpPasswordEncoder.getInstance());
        DelegatingPasswordEncoder delegating = new DelegatingPasswordEncoder(defaultId, encoders);
        delegating.setDefaultPasswordEncoderForMatches(NoOpPasswordEncoder.getInstance());
        return delegating;
    }
}
