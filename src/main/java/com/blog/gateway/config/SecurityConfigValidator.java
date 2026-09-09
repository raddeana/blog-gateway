package com.blog.gateway.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/**
 * 生产密钥启动期强校验（fail-fast）。
 *
 * <p>作为 {@link EnvironmentPostProcessor} 在上下文刷新、任何 bean 实例化之前执行，
 * 因此校验失败时 Netty 端口尚未绑定，应用直接退出。
 *
 * <p>背景：当 {@code application-prod.yml} 中必填的 {@code ${ENV_VAR}} 占位符未设置时，
 * Spring 构造器绑定可能把字面量（如 {@code ${GATEWAY_JWT_SECRET}}）原样注入而非抛
 * “无法解析占位符”。若不显式校验，弱密钥会落到运行期（甚至像 sign-secret 这类无长度
 * 校验的字段会静默生效，等于使用公开常量）。本类在启动时对所有必填密钥做显式校验。
 */
public class SecurityConfigValidator implements EnvironmentPostProcessor {

    private static final Logger log = LoggerFactory.getLogger(SecurityConfigValidator.class);

    /**
     * Bind {@code gateway.*} properties and run secret validation before the context
     * refreshes.
     *
     * @param environment the environment about to be used by the application
     * @param application  the Spring Boot application (unused)
     * @throws IllegalStateException if configuration cannot bind or validation fails
     */
    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        GatewayProps props;
        try {
            props = Binder.get(environment)
                    .bindOrCreate("gateway", GatewayProps.class);
        } catch (Exception e) {
            throw new IllegalStateException("[配置校验失败] gateway 配置结构无法绑定: " + e.getMessage(), e);
        }
        validate(props);
    }

    /**
     * Validate all mandatory secrets: presence, non-placeholder literal, and length
     * / format requirements.
     *
     * @param props the bound gateway properties
     * @throws IllegalStateException with a Chinese remediation hint on any violation
     */
    void validate(GatewayProps props) {
        // ---- JWT secret：≥32 字节，且不是未解析的占位符字面量 ----
        String jwtSecret = props.jwt() == null ? null : props.jwt().secret();
        check(jwtSecret, "gateway.jwt.secret", "GATEWAY_JWT_SECRET", 32);

        // ---- AES master key：64 位 hex（32 字节），可被 hex 解码 ----
        GatewayProps.Security sec = props.security();
        String aesKey = sec == null ? null : sec.aesKey();
        checkSecret(aesKey, "gateway.security.aes-key", "GATEWAY_SECURITY_AES_KEY");
        try {
            byte[] aesBytes = HexFormat.of().parseHex(aesKey.trim());
            if (aesBytes.length != 16 && aesBytes.length != 32) {
                throw fail("gateway.security.aes-key 解码后为 " + aesBytes.length
                        + " 字节，AES 要求 16 或 32 字节（建议 32 字节 / 64 位 hex）");
            }
        } catch (IllegalArgumentException e) {
            // HexFormat.parseHex 对非 hex 字符抛 IllegalArgumentException（IllegalStateException 是其平级类，
            // 不会进入此分支，长度校验抛出的 fail() 直接向上传播）
            throw fail("gateway.security.aes-key 不是合法的十六进制（应为 64 个 hex 字符 / 32 字节）。"
                    + "请用 openssl rand -hex 32 生成并设置环境变量 GATEWAY_SECURITY_AES_KEY");
        }

        // ---- HMAC 主密钥：≥16 字节，且不是字面量 ----
        String signSecret = sec == null ? null : sec.signSecret();
        check(signSecret, "gateway.security.sign-secret", "GATEWAY_SECURITY_SIGN_SECRET", 16);

        // ---- RSA 可选：若配置了则不应是占位符字面量（空串表示禁用） ----
        String rsaPriv = sec == null ? null : sec.rsaPrivateKey();
        if (StringUtils.hasText(rsaPriv) && rsaPriv.contains("${")) {
            throw fail("gateway.security.rsa-private-key 是未解析的占位符；"
                    + "如不启用 RSA 请设为空字符串，否则设置 GATEWAY_RSA_PRIVATE_KEY");
        }

        log.info("Security configuration validated (jwt/aes/sign secrets present and well-formed)");
    }

    /**
     * Assert a secret is present/non-placeholder and meets a minimum UTF-8 byte length.
     *
     * @param value    the configured value
     * @param prop     property path (for error messages)
     * @param envVar   environment variable name that should provide the value
     * @param minBytes minimum required length in bytes
     */
    private void check(String value, String prop, String envVar, int minBytes) {
        checkSecret(value, prop, envVar);
        int len = value.trim().getBytes(StandardCharsets.UTF_8).length;
        if (len < minBytes) {
            throw fail(prop + " 长度仅 " + len + " 字节，要求 ≥ " + minBytes
                    + " 字节。请设置环境变量 " + envVar);
        }
    }

    /**
     * Assert a secret is non-blank and not an unresolved {@code ${...}} literal.
     *
     * @param value  the configured value
     * @param prop   property path (for error messages)
     * @param envVar environment variable name that should provide the value
     */
    private void checkSecret(String value, String prop, String envVar) {
        if (!StringUtils.hasText(value)) {
            throw fail("缺少必填配置 " + prop + "，请设置环境变量 " + envVar);
        }
        String trimmed = value.trim();
        if (trimmed.startsWith("${") || trimmed.endsWith("}")) {
            throw fail(prop + " 是未解析的占位符（" + trimmed
                    + "）。请通过环境变量 " + envVar + " 注入真实值");
        }
    }

    /**
     * Build a uniform fail-fast exception with the validator prefix.
     *
     * @param message Chinese remediation message
     * @return the exception to throw
     */
    private static IllegalStateException fail(String message) {
        return new IllegalStateException("[配置校验失败] " + message);
    }
}
