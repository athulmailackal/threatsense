package com.threatsense.model;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import java.time.LocalDateTime;

/**
 * A security alert. The same row doubles as the "incident" that an administrator
 * investigates: it carries a status (OPEN -> INVESTIGATING -> RESOLVED / FALSE_POSITIVE)
 * and free-text notes.
 */
@Entity
@Table(name = "security_alerts")
public class SecurityAlert {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    public Long employeeId;
    public String username;
    public String fullName;

    public LocalDateTime createdAt;
    public LocalDateTime updatedAt;

    /** What triggered the alert, e.g. "LOGIN_SUCCESS", "LOGIN_FAILED", "FILE_DOWNLOAD". */
    public String eventType;
    /** Human readable summary of the event, e.g. "Login from 203.0.113.45 using Firefox on Linux". */
    @Column(length = 500)
    public String description;

    public int riskScore;
    public int ruleScore;
    /** Raw Isolation Forest anomaly score (0..1, higher = more unusual). */
    public double mlScore;

    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(length = 40)
    public Severity severity;

    /** Explanations of every rule / ML finding that contributed to the score, one per line. */
    @Column(length = 2000)
    public String reasons;

    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(length = 40)
    public ResponseAction responseAction;

    @Enumerated(EnumType.STRING)
    @JdbcTypeCode(SqlTypes.VARCHAR)
    @Column(length = 40)
    public IncidentStatus status = IncidentStatus.OPEN;

    @Column(length = 2000)
    public String adminNotes;

    /** false until an administrator has seen the alert (drives the notification badge). */
    public boolean acknowledged = false;
}
