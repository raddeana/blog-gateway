-- Gateway user table. Run manually in MySQL before starting the gateway.
-- Compatible with both MySQL and H2 (for integration tests).

CREATE TABLE IF NOT EXISTS gateway_user (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    username    VARCHAR(64)  NOT NULL UNIQUE,
    password    VARCHAR(100) NOT NULL,             -- {bcrypt}... or {noop}...
    permissions VARCHAR(500) NOT NULL DEFAULT ''   -- comma-separated permission codes
);

-- Demo data (dev only; production manages users independently)
-- Uses ON DUPLICATE KEY UPDATE for idempotency (MySQL native; H2 MySQL-mode compatible)
INSERT INTO gateway_user (username, password, permissions)
VALUES ('admin', '{noop}admin123', 'blog:read,blog:manage,user:read')
ON DUPLICATE KEY UPDATE username = username;

INSERT INTO gateway_user (username, password, permissions)
VALUES ('reader', '{noop}reader123', 'blog:read')
ON DUPLICATE KEY UPDATE username = username;
