package com.blog.gateway.domain.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

import java.io.Serializable;

/**
 * R2DBC entity for {@code gateway_user} table.
 *
 * <p>Field set is aligned with the user model in {@code blog-user-services}
 * ({@code com.blog.services.users.models.User}) so the two services share a
 * consistent user contract. The extra {@code permissions} column is
 * gateway-specific: it stores the comma-separated permission codes that the
 * gateway needs for route-level authorization without joining the RBAC
 * association tables.
 *
 * <p>Permissions are stored as a comma-separated string in the DB and split
 * into a {@code List<String>} when mapped to {@link AuthUser}.
 */
@Table("gateway_user")
public class User implements Serializable {

    private static final long serialVersionUID = 1L;

    @Id
    private Long id;

    /**
     * 用户名
     */
    @Column("username")
    private String username;

    /**
     * 密码（带编码器前缀，如 {bcrypt}... 或 {noop}...）
     */
    @Column("password")
    private String password;

    /**
     * 邮箱
     */
    @Column("email")
    private String email;

    /**
     * 昵称
     */
    @Column("nickname")
    private String nickname;

    /**
     * 头像URL
     */
    @Column("avatar")
    private String avatar;

    /**
     * 状态：1-正常，0-禁用
     */
    @Column("status")
    private Integer status;

    /**
     * 创建时间（毫秒）
     */
    @Column("create_time")
    private Long createTime;

    /**
     * 更新时间（毫秒）
     */
    @Column("update_time")
    private Long updateTime;

    /**
     * 逗号分隔的权限编码（网关特有，不来自 user-services）
     */
    @Column("permissions")
    private String permissions;

    // --- getters / setters ---

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getNickname() { return nickname; }
    public void setNickname(String nickname) { this.nickname = nickname; }

    public String getAvatar() { return avatar; }
    public void setAvatar(String avatar) { this.avatar = avatar; }

    public Integer getStatus() { return status; }
    public void setStatus(Integer status) { this.status = status; }

    public Long getCreateTime() { return createTime; }
    public void setCreateTime(Long createTime) { this.createTime = createTime; }

    public Long getUpdateTime() { return updateTime; }
    public void setUpdateTime(Long updateTime) { this.updateTime = updateTime; }

    public String getPermissions() { return permissions; }
    public void setPermissions(String permissions) { this.permissions = permissions; }
}
