-- Gateway user table. Run manually in MySQL before starting the gateway.
-- Compatible with both MySQL and H2 (for integration tests).
--
-- 字段集合与 blog-user-services 的 user 表保持一致（email/nickname/avatar/
-- status/create_time/update_time），额外保留网关特有的 permissions 列用于
-- 路由级权限判定，无需关联 RBAC 表。

CREATE TABLE IF NOT EXISTS gateway_user (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    username    VARCHAR(64)  NOT NULL UNIQUE,
    password    VARCHAR(128) NOT NULL,             -- {bcrypt}... or {noop}...
    email       VARCHAR(128)          DEFAULT NULL COMMENT '邮箱',
    nickname    VARCHAR(64)           DEFAULT NULL COMMENT '昵称',
    avatar      VARCHAR(255)          DEFAULT NULL COMMENT '头像URL',
    status      INT           NOT NULL DEFAULT 1 COMMENT '状态：1-正常，0-禁用',
    create_time BIGINT                  DEFAULT NULL COMMENT '创建时间（毫秒）',
    update_time BIGINT                  DEFAULT NULL COMMENT '更新时间（毫秒）',
    permissions VARCHAR(500) NOT NULL DEFAULT ''   -- comma-separated permission codes
);

-- Demo data (dev only; production manages users independently)
-- Uses ON DUPLICATE KEY UPDATE for idempotency (MySQL native; H2 MySQL-mode compatible)
INSERT INTO gateway_user (username, password, email, nickname, status, create_time, update_time, permissions)
VALUES ('admin', '{noop}admin123', 'admin@blog.com', '管理员', 1, 1700000000000, 1700000000000,
        'blog:read,blog:manage,user:read')
ON DUPLICATE KEY UPDATE username = username;

INSERT INTO gateway_user (username, password, email, nickname, status, create_time, update_time, permissions)
VALUES ('reader', '{noop}reader123', 'reader@blog.com', '读者', 1, 1700000000000, 1700000000000,
        'blog:read')
ON DUPLICATE KEY UPDATE username = username;
