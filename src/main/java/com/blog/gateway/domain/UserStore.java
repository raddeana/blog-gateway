package com.blog.gateway.domain;

import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.domain.entity.AuthUser;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * In-memory user repository loaded from {@link GatewayProps#users()}.
 *
 * <p>For demo only. Replace with a reactive user service / DB lookup in production.
 */
@Component
public class UserStore {

    private final Map<String, AuthUser> byUsername;

    public UserStore(GatewayProps props) {
        List<GatewayProps.DemoUser> users = props.users() == null ? List.of() : props.users();
        this.byUsername = users.stream()
                .collect(Collectors.toUnmodifiableMap(
                        GatewayProps.DemoUser::username,
                        u -> new AuthUser(
                                u.username(),                 // uid = username (demo)
                                u.username(),
                                u.password(),
                                u.permissions() == null ? List.of() : u.permissions()
                        )));
    }

    public AuthUser findByUsername(String username) {
        return username == null ? null : byUsername.get(username);
    }
}
