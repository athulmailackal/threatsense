package com.threatsense.service;

import com.threatsense.detection.EventContext;
import com.threatsense.detection.Finding;
import com.threatsense.detection.RiskAssessment;
import com.threatsense.model.*;
import com.threatsense.repository.SecurityAlertRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

/**
 * INCIDENT MANAGEMENT (step 5 of the pipeline + the admin side).
 * Creates alerts when the risk is high enough, and lets administrators acknowledge them,
 * change their status (OPEN -> INVESTIGATING -> RESOLVED / FALSE_POSITIVE), add notes
 * and export them as a CSV report.
 */
@Service
public class IncidentService {
    private final SecurityAlertRepository alertRepo;

    public IncidentService(SecurityAlertRepository alertRepo) {
        this.alertRepo = alertRepo;
    }

    /** Called by ThreatAnalysisService when an event's score reaches the alert threshold. */
    public SecurityAlert createAlert(EventContext c, RiskAssessment a, ResponseAction action) {
        SecurityAlert alert = new SecurityAlert();
        alert.employeeId = c.employee.id;
        alert.username = c.employee.username;
        alert.fullName = c.employee.fullName;
        alert.createdAt = LocalDateTime.now();
        alert.updatedAt = alert.createdAt;
        alert.eventType = c.eventType();
        alert.description = c.describe();
        alert.riskScore = a.totalScore();
        alert.ruleScore = a.ruleScore();
        alert.mlScore = Math.round(a.mlScore() * 1000) / 1000.0;
        alert.severity = a.severity();
        alert.reasons = a.findings().stream()
                .map(f -> "[+" + f.points() + "] " + f.rule() + ": " + f.description())
                .collect(Collectors.joining("\n"));
        alert.responseAction = action;
        alert.status = IncidentStatus.OPEN;
        return alertRepo.save(alert);
    }

    /** Record an access-denied security event (unknown username, banned account, or locked account). */
    public SecurityAlert createAccessDeniedAlert(Employee emp, String username, String eventType,
                                                 String description, int riskScore, Severity severity,
                                                 ResponseAction action, String reason) {
        String safeUser = username == null || username.isBlank() ? "(unknown)" : username.trim();
        if (safeUser.length() > 100) safeUser = safeUser.substring(0, 100);

        SecurityAlert alert = new SecurityAlert();
        alert.employeeId = emp == null ? null : emp.id;
        alert.username = emp == null ? safeUser : emp.username;
        alert.fullName = emp == null ? "Unknown user" : emp.fullName;
        alert.createdAt = LocalDateTime.now();
        alert.updatedAt = alert.createdAt;
        alert.eventType = eventType;
        alert.description = description;
        alert.riskScore = riskScore;
        alert.ruleScore = riskScore;
        alert.mlScore = 0;
        alert.severity = severity;
        alert.reasons = reason;
        alert.responseAction = action;
        alert.status = IncidentStatus.OPEN;
        return alertRepo.save(alert);
    }

    public List<SecurityAlert> list(IncidentStatus status, Severity severity) {
        if (status != null && severity != null) {
            return alertRepo.findByStatusAndSeverityOrderByCreatedAtDesc(status, severity);
        }
        if (status != null) {
            return alertRepo.findByStatusOrderByCreatedAtDesc(status);
        }
        if (severity != null) {
            return alertRepo.findBySeverityOrderByCreatedAtDesc(severity);
        }
        return alertRepo.findAllByOrderByCreatedAtDesc();
    }

    public SecurityAlert get(Long id) {
        return alertRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("Alert not found: " + id));
    }

    /** Administrator updates the status and/or notes of an incident. Viewing it also acknowledges it. */
    public SecurityAlert update(Long id, IncidentStatus status, String notes) {
        SecurityAlert a = get(id);
        if (status != null) a.status = status;
        if (notes != null) a.adminNotes = notes.length() > 2000 ? notes.substring(0, 2000) : notes;
        a.acknowledged = true;
        a.updatedAt = LocalDateTime.now();
        return alertRepo.save(a);
    }

    public void acknowledge(Long id) {
        SecurityAlert a = get(id);
        a.acknowledged = true;
        alertRepo.save(a);
    }

    public void acknowledgeAll() {
        List<SecurityAlert> unread = alertRepo.findAll().stream().filter(a -> !a.acknowledged).toList();
        unread.forEach(a -> a.acknowledged = true);
        alertRepo.saveAll(unread);
    }

    public long unreadCount() { return alertRepo.countByAcknowledgedFalse(); }

    // ---------------- report generation ----------------

    /** Build a CSV security report of the given alerts. */
    public String toCsv(List<SecurityAlert> alerts) {
        StringBuilder sb = new StringBuilder(
                "ID,Time,Employee,Event,Description,Risk Score,Severity,Rule Score,ML Score,Response,Status,Reasons,Admin Notes\n");
        for (SecurityAlert a : alerts) {
            sb.append(a.id).append(',')
              .append(csv(String.valueOf(a.createdAt))).append(',')
              .append(csv(a.username)).append(',')
              .append(csv(a.eventType)).append(',')
              .append(csv(a.description)).append(',')
              .append(a.riskScore).append(',')
              .append(a.severity).append(',')
              .append(a.ruleScore).append(',')
              .append(a.mlScore).append(',')
              .append(a.responseAction).append(',')
              .append(a.status).append(',')
              .append(csv(a.reasons)).append(',')
              .append(csv(a.adminNotes)).append('\n');
        }
        return sb.toString();
    }

    /** Quote a CSV field; a leading = + - @ is neutralised so Excel cannot run it as a formula. */
    private static String csv(String s) {
        if (s == null) return "";
        String v = s.replace("\"", "\"\"").replace("\r", " ");
        if (!v.isEmpty() && "=+-@".indexOf(v.charAt(0)) >= 0) v = "'" + v;
        return "\"" + v + "\"";
    }
}
