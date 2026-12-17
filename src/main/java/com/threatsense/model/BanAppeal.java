package com.threatsense.model;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import java.time.LocalDateTime;

/**
 * A ban appeal submitted by a banned employee and reviewed by an administrator.
 */
@Entity
@Table(name = "ban_appeals")
public class BanAppeal {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    public Long employeeId;
    public String username;
    public String fullName;
    public String department;

    @Column(length = 500)
    public String banReason;

    @Column(length = 2000, nullable = false)
    public String message;

    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(length = 40)
    public AppealStatus status = AppealStatus.PENDING;

    @Column(length = 1000)
    public String adminNotes;

    public LocalDateTime createdAt;
    public LocalDateTime reviewedAt;
    public String reviewedBy;
}
