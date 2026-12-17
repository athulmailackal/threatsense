package com.threatsense.model;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import java.time.LocalDateTime;

/** One file operation (view / download / upload / delete) performed by an employee. */
@Entity
@Table(name = "activity_logs", indexes = @Index(columnList = "employeeId,timestamp"))
public class ActivityLog {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    public Long employeeId;
    public String username;
    public LocalDateTime timestamp;

    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(length = 40)
    public ActivityType type;

    public String resourceName;
    /** Column is named is_sensitive because SENSITIVE is a reserved word in MySQL. */
    @Column(name = "is_sensitive")
    public boolean sensitive;
    public int sizeKb;
    public String ip;
    public String device;

    public int riskScore;

    @Column(length = 255)
    public String features;
}
