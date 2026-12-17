package com.threatsense.service;

import com.threatsense.model.Employee;
import com.threatsense.model.ResponseAction;
import com.threatsense.model.Severity;
import com.threatsense.repository.EmployeeRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

/**
 * AUTOMATED SECURITY RESPONSE (step 6 of the pipeline).
 *
 *   LOW      -> LOGGED              only recorded
 *   MEDIUM   -> ADMIN_NOTIFIED      alert appears in the admin dashboard (notification badge)
 *   HIGH     -> ACCOUNT_LOCKED      session terminated + account temporarily locked for N minutes + admin notified
 *   CRITICAL -> ACCOUNT_BANNED      risk score 80+ automatically bans account + admin notified
 *
 * Administrator accounts are never locked or banned out (otherwise an attacker could lock the admin
 * out); for them HIGH/CRITICAL only notify.
 */
@Service
public class ResponseService {
    private static final Logger log = LoggerFactory.getLogger(ResponseService.class);

    private final EmployeeRepository employeeRepo;

    @Value("${threatsense.response.lock-minutes:15}")
    private int lockMinutes;

    @Value("${threatsense.response.autoban-score:80}")
    private int autobanScore;

    public ResponseService(EmployeeRepository employeeRepo) {
        this.employeeRepo = employeeRepo;
    }

    /** Decide and APPLY the response for the given severity. */
    public ResponseAction respond(Employee emp, Severity severity) {
        return respond(emp, severity, severity == Severity.CRITICAL ? autobanScore : 0);
    }

    /** Decide and APPLY the response for the given severity and numeric risk score. */
    public ResponseAction respond(Employee emp, Severity severity, int riskScore) {
        if (riskScore >= autobanScore || severity == Severity.CRITICAL) {
            if (emp.isAdmin()) return ResponseAction.ADMIN_NOTIFIED;
            LocalDateTime now = LocalDateTime.now();
            emp.banned = true;
            emp.bannedAt = now;
            emp.banReason = "Automated security ban (risk score " + riskScore + "/100)";
            emp.lockedUntil = null;
            emp.forceLogoutAt = now;
            employeeRepo.save(emp);
            log.warn("[SECURITY RESPONSE] account {} auto-banned (risk score {})", emp.username, riskScore);
            return ResponseAction.ACCOUNT_BANNED;
        }
        switch (severity) {
            case LOW:
                return ResponseAction.LOGGED;

            case MEDIUM:
                log.warn("[SECURITY ALERT] administrators notified about {}", emp.username);
                return ResponseAction.ADMIN_NOTIFIED;

            case HIGH:
                if (emp.isAdmin()) return ResponseAction.ADMIN_NOTIFIED;
                // Terminate active sessions and temporarily restrict login for lockMinutes.
                LocalDateTime now = LocalDateTime.now();
                emp.forceLogoutAt = now;
                emp.lockedUntil = now.plusMinutes(lockMinutes);
                employeeRepo.save(emp);
                log.warn("[SECURITY RESPONSE] account {} locked until {}", emp.username, emp.lockedUntil);
                return ResponseAction.ACCOUNT_LOCKED;

            default:
                return ResponseAction.LOGGED;
        }
    }

    /** Administrator action: lift a restriction. */
    public void unlock(Employee emp) {
        emp.lockedUntil = null;
        emp.unbannedAt = LocalDateTime.now();
        employeeRepo.save(emp);
    }

    /** Administrator action: ban a non-admin account and terminate any active sessions. */
    public void ban(Employee emp, String reason) {
        if (emp.isAdmin()) {
            throw new IllegalArgumentException("Administrator accounts cannot be banned");
        }
        LocalDateTime now = LocalDateTime.now();
        emp.banned = true;
        emp.bannedAt = now;
        emp.banReason = (reason == null || reason.isBlank()) ? null : reason.trim();
        emp.lockedUntil = null;
        emp.forceLogoutAt = now;
        employeeRepo.save(emp);
        log.warn("[ADMIN ACTION] account {} banned{}", emp.username,
                emp.banReason != null ? " (" + emp.banReason + ")" : "");
    }

    /** Administrator action: lift an administrator ban (and any temporary lock). */
    public void unban(Employee emp) {
        emp.banned = false;
        emp.bannedAt = null;
        emp.banReason = null;
        emp.lockedUntil = null;
        emp.unbannedAt = LocalDateTime.now();
        employeeRepo.save(emp);
        log.info("[ADMIN ACTION] account {} unbanned", emp.username);
    }
}
