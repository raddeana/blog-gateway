# blog-gateway

基于 Spring Cloud Gateway 的反应式网关服务，承担代理转发、登录鉴权与一组纵深安全防护（加解密、防重放、防篡改、CSRF、非法字符校验、二次校验、限流）。

## 技术栈

| 项 | 选型 |
|---|---|
| 框架 | Spring Boot 3.4.3 + Spring Cloud Gateway 2024.0.x（WebFlux 反应式）|
| JDK | Java 24（pom `--release 24`，JDK 17+ 均可编译运行）|
| 构建 | Maven（单模块）|
| 认证 | JWT（jjwt 0.12.6），无状态 |
| 存储 | Redis（Reactive）— nonce 去重 / token 黑名单 / 限流计数 |
| 加密 | JCE 内置：AES-256-GCM、RSA、HMAC-SHA256（无 BouncyCastle）|

## 快速开始

### 环境要求
- JDK 17+（推荐 24）
- Maven 3.6+
- Redis（127.0.0.1:6379，默认配置）

### 构建与运行
```bash
mvn -DskipTests package        # 产出 target/blog-gateway-1.0.0.jar
java -jar target/blog-gateway-1.0.0.jar
# 默认监听 8080；如需改端口: --server.port=9090
```

### 演示账号（写在 application.yml，生产请替换）
| 用户 | 密码 | 权限 |
|---|---|---|
| admin | admin123 | blog:read, blog:manage, user:read |
| reader | reader123 | blog:read |

## 配置说明（application.yml）

```yaml
gateway:
  jwt:                          # JWT 签发参数
    secret: "<base64-256bit>"   # 签名密钥，生产务必替换
    access-token-ttl: 900       # 15 min
    refresh-token-ttl: 604800   # 7 days
    secondary-token-ttl: 300   # 5 min
  security:
    aes-key: "<64-hex>"         # AES-256-GCM 主密钥（32 字节 hex）
    rsa-private-key: "..."      # 可选：RSA 私钥（占位串则禁用 RSA，仅走 AES 主密钥）
    rsa-public-key: "..."
    sign-secret: "..."          # HMAC 主密钥（派生为 per-user signKey）
    replay-timestamp-skew-seconds: 300   # 时间戳容忍 ±5 min
    nonce-ttl-seconds: 600               # nonce 去重窗口 10 min
    csrf-allowed-origins: ["http://localhost:8080", "http://localhost:5173"]
    rate-limit: { enabled: true, window-seconds: 60, max-requests: 120 }
    enabled: true               # 总开关；false 时全部安全过滤器直通
  route-rules:                  # 路径 → 安全规则（单一事实来源）
    - { pattern: /api/blog/admin/**, required-permission: blog:manage, secondary: true,  encrypt: true }
    - { pattern: /api/blog/**,      required-permission: blog:read,   secondary: false, encrypt: false }
    - { pattern: /api/user/**,      required-permission: user:read,   secondary: false, encrypt: false }
  users: [...]                  # 演示用户（生产替换为用户中心 / DB）
```

下游服务路由通过 `spring.cloud.gateway.routes` 声明，`/auth/**` 由网关自身处理不转发。

## 架构与模块

```
com.blog.gateway
├── GatewayApplication           # 启动入口
├── config/                      # 配置绑定（GatewayProps / RouteRuleRegistry / RedisConfig / BeansConfig）
├── common/                      # Result/ResultCode、BizException、FilterResponses、SecurityHeaders、CharBlacklist
├── security/                    # JwtUtil、CryptoUtil、SignatureUtil、NonceStore、TokenBlacklist、RateLimiter
├── domain/                       # DTO（LoginRequest/Response/RefreshRequest/SecondaryAuth*）、AuthUser、UserStore
├── service/                     # AuthService、PermissionService、SecondaryAuthService
├── filter/                       # 9 个 WebFilter（按 order 串联）
└── controller/                  # AuthController（reactive）
```

## 安全过滤链（核心）

9 个 `WebFilter` 按以下 order 串联（值越小越先执行）：

| Order | Filter | 职责 |
|---:|---|---|
| -200 | [IllegalCharFilter](src/main/java/com/blog/gateway/filter/IllegalCharFilter.java) | 非法字符校验（path / query；body 在 CryptoFilter 解密后校验）|
| -150 | [CsrfFilter](src/main/java/com/blog/gateway/filter/CsrfFilter.java) | 防伪造：双重提交 token + Origin/Referer 白名单 |
| -120 | [AntiReplayFilter](src/main/java/com/blog/gateway/filter/AntiReplayFilter.java) | 防重放：nonce + timestamp，Redis `SET NX EX` |
| -100 | [JwtAuthFilter](src/main/java/com/blog/gateway/filter/JwtAuthFilter.java) | JWT 校验 + 黑名单 + 注入 uid/perms/signKey |
|  -80 | [CryptoFilter](src/main/java/com/blog/gateway/filter/CryptoFilter.java) | 数据加解密：AES-256-GCM，请求解密 / 响应加密（ServerHttpResponseDecorator）|
|  -60 | [AntiTamperFilter](src/main/java/com/blog/gateway/filter/AntiTamperFilter.java) | 防篡改：HMAC-SHA256(method\npath\nts\nnonce\nsha256(body)) |
|  -40 | [RateLimitFilter](src/main/java/com/blog/gateway/filter/RateLimitFilter.java) | 访问控制：Redis Lua 原子计数限流（per uid 或 IP）|
|  -20 | [PermissionFilter](src/main/java/com/blog/gateway/filter/PermissionFilter.java) | 路由级权限：路径匹配规则 + perms.contains |
|  -10 | [SecondaryAuthFilter](src/main/java/com/blog/gateway/filter/SecondaryAuthFilter.java) | 二次密码校验：敏感路由需短令牌（5 min）|

**顺序原则**：先做廉价的输入校验（非法字符、CSRF），再做签名/防重放，然后解密请求体 → 鉴权 → 限流/二次校验。CryptoFilter 在鉴权前，因后端拿到的是明文。

## API 端点（/auth/**，由网关自身处理）

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| POST | /auth/login | 公开（需 X-Nonce + X-Timestamp）| 用户名密码 → accessToken/refreshToken/signKey/csrfToken |
| POST | /auth/logout | Bearer + CSRF + 签名 | 把 jti 写入 Redis 黑名单（TTL=剩余有效期）|
| POST | /auth/refresh | 公开（需 X-Nonce + X-Timestamp）| refreshToken → 新 accessToken |
| POST | /auth/secondary | Bearer + CSRF + 签名 | 二次密码 → 5 min 短令牌 |
| GET  | /auth/check | Bearer | 校验当前 token 有效性 |

## 客户端调用约定（安全开启时）

### 登录
```bash
curl -X POST http://localhost:8080/auth/login \
  -H "X-Nonce: <uuid>" -H "X-Timestamp: <ms>" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}'
# 返回: { code:200, data:{ accessToken, refreshToken, signKey, csrfToken, expiresIn, permissions } }
# 同时 Set-Cookie: CSRF-TOKEN=<csrf>; SameSite=Lax
```

### 受保护路由（GET，无需防重放/签名）
```bash
curl http://localhost:8080/api/blog/list -H "Authorization: Bearer <accessToken>"
```

### 写操作（POST/PUT/DELETE，完整安全头）
```bash
curl -X POST http://localhost:8080/auth/secondary \
  -H "Authorization: Bearer <accessToken>" \
  -H "X-Nonce: <uuid>" -H "X-Timestamp: <ms>" \
  -H "X-CSRF-Token: <csrf>" -H "Cookie: CSRF-TOKEN=<csrf>" \
  -H "X-Signature: <base64-HMAC>" \
  -H "Content-Type: application/json" \
  -d '{"password":"admin123"}'
```

签名串（HMAC-SHA256，key = 登录返回的 signKey 解 base64）：
```
method\npath\ntimestamp\nnonce\nsha256hex(body)
```

### 敏感路由（如 /api/blog/admin/**）
额外需 `X-Secondary-Token: <短令牌>`，且该路由默认开启响应加密（响应体为 base64(iv||密文)）。

### 加密请求
任意路由带 `X-Encrypt: 1` 头，body 为 base64(iv||密文)（AES-256-GCM，主密钥来自配置）。

## 安全机制详解

| 机制 | 实现要点 |
|---|---|
| 请求参数加密/响应解密 | AES-256-GCM；wire 格式 = base64(iv(12B) ‖ cipher+tag)；可选 RSA 协商 per-request key（X-Data-Key）|
| 防请求伪造（CSRF）| 双重提交：X-CSRF-Token 头 == CSRF-TOKEN cookie；同时校验 Origin/Referer 在白名单 |
| 防篡改 | HMAC-SHA256(method\npath\nts\nnonce\nsha256(body))；per-user signKey 由服务端主密钥派生 |
| 数据加解密 | 同 AES-GCM 通道；CryptoFilter 用 ServerHttpResponseDecorator 重写 writeWith |
| 非法字符校验 | null 字节、控制字符、SQL 注入模式（`' or '1'='1`、`union select`、`--` 等）、XSS（`<script>`、`javascript:`、`onerror=` 等）|
| 防重放 | X-Nonce + X-Timestamp；时间戳 ±5min 容忍；Redis `SET gw:nonce:<n> 1 NX EX 600` |
| 二次密码校验 | 敏感路由需 X-Secondary-Token（5 min 短 JWT，subject=uid，type=secondary）|
| 限流 | Redis Lua 原子 INCR+EXPIRE；per uid（登录后）或 per IP（未登录）|
| 登出黑名单 | jti 写入 Redis `gw:blacklist:<jti>`，TTL=token 剩余有效期；JwtAuthFilter 校验 |

## 测试

### CI 回归（自包含，`mvn test`）
[GatewaySecurityIntegrationTest.java](src/test/java/com/blog/gateway/GatewaySecurityIntegrationTest.java) — `@SpringBootTest(RANDOM_PORT)`，内嵌 mock 下游，14 个场景覆盖完整安全链。本地无 Redis 时自动跳过（Assumptions.abort）。

```bash
mvn test
# Tests run: 14, Failures: 0, Errors: 0, Skipped: 0
```

### 手动冒烟（需先启动 Redis + 网关 + MockUpstream）
```bash
# 1. 启动 mock 下游（9001）
javac src/test/scripts/MockUpstream.java -d target/mock
java -cp target/mock MockUpstream

# 2. 启动网关（8080）
java -jar target/blog-gateway-1.0.0.jar

# 3. Linux / macOS / Git Bash
chmod +x src/test/scripts/smoke.sh && src/test/scripts/smoke.sh

# 3. Windows PowerShell
powershell -NoProfile -ExecutionPolicy Bypass -File src/test/scripts/smoke.ps1
```

两个脚本场景对齐（14 项）：登录、JWT 校验、防重放、代理转发、权限拒绝、缺 token 401、非法字符、二次校验缺失、二次密码签发、篡改签名拒绝、响应加密、refresh、登出黑名单、注销后 401。

## 生产化清单

- [ ] 替换 `gateway.jwt.secret` / `gateway.security.aes-key` / `sign-secret` 为强随机值
- [ ] 配置真实 RSA 密钥对（启用 per-request key 协商）
- [ ] `users` 替换为用户中心 / DB（密码用 `{bcrypt}...`）
- [ ] `csrf-allowed-origins` 收敛到实际前端域名
- [ ] 下游路由 `uri` 指向真实服务
- [ ] HTTPS 终结（nginx / load balancer），cookie 标记 `secure: true`
- [ ] 日志脱敏（避免 accessToken / signKey 落盘）
- [ ] 监控：限流计数、黑名单大小、过滤器拒绝率

## 许可

内部项目，未指定开源协议。
