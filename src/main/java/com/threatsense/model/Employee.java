package com.threatsense.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import java.time.LocalDateTime;

/**
 * An employee (or administrator) account.
 * NOTE: fields are public to keep the demo code short. Hibernate uses field access
 * (because @Id is on a field) and Jackson serialises public fields automatically.
 */
@Entity
@Table(name = "employees")
public class Employee {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    @Column(unique = true, nullable = false)
    public String username;

    /** BCrypt hash - never sent to the browser (@JsonIgnore). */
    @JsonIgnore
    public String passwordHash;

    public String fullName;
    public String department;

    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(length = 40)
    public Role role = Role.EMPLOYEE;

    /** Set by the automated response: account is restricted until this time. */
    public LocalDateTime lockedUntil;

    /** Set by the automated response: any session created before this time is invalid. */
    public LocalDateTime forceLogoutAt;

    /** Set by an administrator: account is permanently banned until unbanned. */
    public Boolean banned = false;

    /** Timestamp when the account was banned (null when not banned). */
    public LocalDateTime bannedAt;

    /** Optional reason provided by the administrator when banning the account. */
    public String banReason;

    /** Timestamp when an administrator last unlocked/unbanned this account (resets prior failed-login streak). */
    public LocalDateTime unbannedAt;

    /** True while the account is temporarily restricted. */
    public boolean isLocked() {
        return lockedUntil != null && lockedUntil.isAfter(LocalDateTime.now());
    }

    /** True when the account has been banned by an administrator. */
    public boolean isBanned() {
        return Boolean.TRUE.equals(banned);
    }

    @JsonIgnore
    public boolean isAdmin() { return role == Role.ADMIN; }
}
