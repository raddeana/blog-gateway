# Blog Gateway 服务实现计划

## Context（背景与目标）

`d:\github\blog-gateway` 当前是一个空的 Maven 风格仓库（仅有 README）。需要从零构建一个生产级 Java 网关服务，作为博客系统的统一入口，承担：

1. **代理转发**：按路由配置将请求转发到后端微服务（blog/user 等）。
2. **登录/登出**：基于 JWT 的无状态认证，登出靠 Redis 黑名单。
3. **请求权限验证**：路由级权限校验，JWT claims 携带用户权限。
4. **访问控制与安全**（核心）：
   - 请求参数加密 / 响应解密（AES-GCM 对称，RSA 协商密钥）
   - 防请求伪造攻击（CSRF，双重提交 token + Origin 校验）
   - 防篡改（HMAC-SHA256 签名：method+path+timestamp+nonce+bodyHash）
   - 数据加解密（同 AES-GCM 通道）
   - 非法字符校验（控制字符、null 字节、SQL 注入/XSS 模式）
   - 防重放（nonce + timestamp，Redis SETNX 原子去重）
   - 二次密码校验（敏感操作 5 分钟短令牌）

## 技术栈

| 项 | 选型 |
|---|---|
| 框架 | Spring Boot 3.4.x + Spring Cloud Gateway 2024.0.x（WebFlux 反应式）|
| JDK | Java 24 |
| 构建 | Maven（单模块）|
| 认证 | JWT（jjwt 0.12.x），无状态 |
| 存储 | Redis（ReactiveRedisTemplate）— nonce 去重、token 黑名单、限流计数 |
| JSON | Jackson |
| DTO | Java record（减少样板，Java 24 原生支持）|
| 加密 | JCE 内置（AES-GCM、RSA、HMAC），无需 BouncyCastle |

## 架构与模块结构

```
src/main/java/com/blog/gateway/
├── GatewayApplication.java
├── config/
│   ├── GatewayRoutesConfig.java      # 静态路由 + 路由→权限映射
│   ├── RedisConfig.java              # ReactiveRedisTemplate / 序列化
│   ├── JwtConfig.java                # @ConfigurationProperties(secret/exp)
│   └── SecurityProps.java            # 安全开关/密钥/容忍窗口配置
├── controller/
│   └── AuthController.java           # /auth/login /auth/logout /auth/refresh /auth/secondary /auth/check
├── domain/
│   ├── dto/                          # LoginRequest/Response, SecondaryAuthRequest 等 record
│   └── entity/                       # AuthUser（含 permissions）
├── filter/                           # GlobalFilter（按 order 串联）
│   ├── IllegalCharFilter.java        # order=-200  非法字符校验（最先）
│   ├── CsrfFilter.java               # order=-150  防伪造（Origin + CSRF token）
│   ├── AntiReplayFilter.java         # order=-100  nonce+timestamp（Redis SETNX）
│   ├── AntiTamperFilter.java         # order=-80   HMAC 签名校验
│   ├── CryptoFilter.java             # order=-60   请求体解密 + 响应体加密（decorate）
│   ├── RateLimitFilter.java          # order=-40   登录用户/IP 限流（Redis 原子计数）
│   ├── JwtAuthFilter.java            # order=-20   JWT 校验 + claims 注入
│   ├── PermissionFilter.java         # order=-10    路由权限校验
│   └── SecondaryAuthFilter.java      # order=0      敏感路由二次令牌校验
├── security/
│   ├── JwtUtil.java                  # 签发/解析/校验
│   ├── CryptoUtil.java               # AES-GCM 加解密、RSA 密钥协商
│   ├── SignatureUtil.java            # HMAC-SHA256
│   ├── NonceStore.java               # Redis nonce 去重（SETNX + TTL）
│   ├── TokenBlacklist.java           # Redis 黑名单（jti → TTL=剩余 exp）
│   └── RateLimiter.java              # Redis 原子计数限流
├── service/
│   ├── AuthService.java              # 登录/登出/刷新/二次校验逻辑
│   ├── PermissionService.java        # 路由→权限匹配
│   └── SecondaryAuthService.java     # 短令牌签发/校验
└── common/
    ├── exception/                    # BizException, GlobalExceptionHandler(WebFlux)
    ├── result/                       # Result<T> record, ResultCode
    └── constant/                     # SecurityHeaders, CharBlacklist
```

## 关键设计点

### 1. 过滤器执行顺序（统一 Order）
按上面 order 值串联。顺序原则：先做廉价的输入校验（非法字符、CSRF），再做签名/防重放，最后解密请求体 → 鉴权 → 鉴权后才限流/二次校验。**CryptoFilter 在鉴权前**，因后端拿到的是明文；响应方向用 `ServerHttpResponse.decorate()` 在链路返回时加密响应体。

### 2. CryptoFilter 响应体加密（反应式难点）
WebFlux 不能直接改 body，需用 `ServerHttpResponseDecorator` 重写 `writeWith`，缓存 `DataBuffer` → 解码 JSON → AES 加密 → 包成新 DataBuffer。仅在路由配置开启 `encrypt=true` 或请求头 `X-Encrypt: 1` 时启用，非加密接口直通。

### 3. 防重放
请求头 `X-Nonce`(UUID) + `X-Timestamp`(毫秒)。时间戳 ±5min 容忍（可配）。`NonceStore.checkAndMark(nonce)` 用 Redis `SET key 1 NX EX 600`，返回 false 即重放。

### 4. 防篡改签名
请求头 `X-Signature`(base64 HMAC-SHA256)。签名串 = `method\npath\ntimestamp\nnonce\nsha256(body)`，密钥由会话派生（登录返回的 `signKey`，存 JWT claims）。无签名或签名不符 → 403。

### 5. JWT 设计
- accessToken: 15min，claims = {uid, username, perms[], jti}
- refreshToken: 7d，仅用于换 access
- 二次令牌 secondaryToken: 5min，独立签名，claims = {uid, scope=secondary}
- 登出：把 jti 写入 Redis 黑名单，TTL = token 剩余有效期；JwtAuthFilter 校验黑名单。

### 6. 路由 + 权限映射
`GatewayRoutesConfig` 注入 `RouteLocator` builder 定义静态路由；同时维护 `Map<pathPattern, requiredPerm>`（从配置读，便于扩展为 DB）。`PermissionFilter` 取当前路由匹配项，校验 `perms.contains(requiredPerm)`。

### 7. 非法字符校验
`IllegalCharFilter`：扫描 query string、表单字段、JSON body 顶层字符串值。黑名单：null 字节 `\0`、控制字符 `\u0000-\u001F`（除 \t\r\n）、SQL 关键字注入模式（`--`、`/* */`、`' or '1'='1` 等）、XSS（`<script>`、`javascript:`、`onerror=`）。命中即 400。

### 8. CSRF
- 安全方法 GET/HEAD/OPTIONS 直通。
- 写方法校验 `X-CSRF-Token` 头 == 客户端 Cookie `CSRF-TOKEN` 值（双重提交），同时校验 `Origin/Referer` 在白名单。
- 登录成功返回 CSRF token，前端写 cookie（SameSite=Lax）。

## 关键文件清单（按实现顺序）

1. `pom.xml` — 依赖与 Java 24 编译配置
2. `application.yml` — 路由、Redis、JWT 密钥、安全开关
3. `GatewayApplication.java`
4. `common/result/Result.java`, `ResultCode.java`
5. `common/exception/BizException.java`, `GlobalExceptionHandler.java`
6. `common/constant/SecurityHeaders.java`, `CharBlacklist.java`
7. `config/SecurityProps.java`, `JwtConfig.java`, `RedisConfig.java`, `GatewayRoutesConfig.java`
8. `security/JwtUtil.java`, `CryptoUtil.java`, `SignatureUtil.java`, `NonceStore.java`, `TokenBlacklist.java`, `RateLimiter.java`
9. `domain/dto/*.java`, `domain/entity/AuthUser.java`
10. `service/AuthService.java`, `PermissionService.java`, `SecondaryAuthService.java`
11. `filter/*.java`（9 个 GlobalFilter，按 order）
12. `controller/AuthController.java`（reactive，返回 Mono）
13. `resources/data/users.json` 或硬编码 mock 用户（演示用，不引 DB）

## 验证方式（端到端）

启动前置：本地 Redis（6379）。启动：`mvn spring-boot:run`。

```bash
# 1. 登录
curl -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}'
# 返回 accessToken/refreshToken/signKey/csrfToken

# 2. 带 token 访问受保护路由
curl http://localhost:8080/api/blog/list \
  -H "Authorization: Bearer <accessToken>"

# 3. 防重放：相同 nonce 发两次，第二次 403
# 4. 防篡改：改 body 不改 signature，403
# 5. 加密接口：带 X-Encrypt:1 + 加密 body，响应为密文
# 6. 敏感操作未带 secondary token → 403；先 /auth/secondary 拿短令牌再访问 → 200
# 7. 登出后 accessToken 进黑名单，再访问 → 401
```

并发编译验证：`mvn -q -DskipTests package` 应产出可运行 jar。
