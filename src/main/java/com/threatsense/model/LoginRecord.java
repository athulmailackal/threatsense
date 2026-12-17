package com.threatsense.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

/** One login attempt (successful or failed) - the raw material for behaviour analytics. */
@Entity
@Table(name = "login_records", indexes = @Index(columnList = "employeeId,timestamp"))
public class LoginRecord {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    /** null when the username does not exist. */
    public Long employeeId;
    public String username;
    public LocalDateTime timestamp;
    public String ip;
    public String device;
    public boolean success;

    /** Final risk score (0-100) computed for this event. Low-risk events are used to learn "normal". */
    public int riskScore;

    /** The 8 numeric features fed to the Isolation Forest, stored as CSV (see FeatureVector). */
    @Column(length = 255)
    public String features;
}
