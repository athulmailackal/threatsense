package com.threatsense.service;

import com.threatsense.model.Employee;
import com.threatsense.model.LoginRecord;
import com.threatsense.model.ResponseAction;
import com.threatsense.model.Severity;
import com.threatsense.repository.EmployeeRepository;
import com.threatsense.repository.LoginRecordRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Employee authentication. Checks the password and hands every attempt (good or bad)
 * to ThreatAnalysisService so it becomes part of the behaviour analytics.
 */
@Service
public class AuthService {

    /** Result of a login attempt. {@code employee} is set on success, or when {@code banned} is true. */
    public record LoginResult(boolean success, String message, Employee employee, boolean banned) {
        public LoginResult(boolean success, String message, Employee employee) {
            this(success, message, employee, false);
        }
    }

    private final EmployeeRepository employeeRepo;
    private final LoginRecordRepository loginRepo;
    private final PasswordEncoder encoder;
    private final ThreatAnalysisService analysis;
    private final IncidentService incidents;

    public AuthService(EmployeeRepository employeeRepo, LoginRecordRepository loginRepo,
                       PasswordEncoder encoder, ThreatAnalysisService analysis,
                       IncidentService incidents) {
        this.employeeRepo = employeeRepo;
        this.loginRepo = loginRepo;
        this.encoder = encoder;
        this.analysis = analysis;
        this.incidents = incidents;
    }

    public LoginResult login(String username, String password, String ip, String device) {
        LocalDateTime now = LocalDateTime.now();
        Employee emp = username == null ? null : employeeRepo.findByUsername(username.trim()).orElse(null);

        // --- Case 1: the username does not exist. Record it (no profile to analyse) and reject. ---
        if (emp == null) {
            recordPlain(null, username, ip, device, now, 15);
            String safeUser = username == null || username.isBlank() ? "(unknown)" : username.trim();
            incidents.createAccessDeniedAlert(null, safeUser, "LOGIN_FAILED",
                    "Login attempt for unknown username '" + safeUser + "' from " + ip + " using " + device,
                    15, Severity.LOW, ResponseAction.LOGGED,
                    "[+15] UNKNOWN_USER_LOGIN: Login attempt for non-existent account '" + safeUser + "'");
            return new LoginResult(false, "Invalid username or password.", null);
        }

        // --- Case 2: account is banned by an administrator. ---
        if (emp.isBanned()) {
            recordPlain(emp, username, ip, device, now, 50);
            incidents.createAccessDeniedAlert(emp, emp.username, "LOGIN_BLOCKED_BANNED",
                    "Blocked login attempt on banned account from " + ip + " using " + device,
                    50, Severity.MEDIUM, ResponseAction.ADMIN_NOTIFIED,
                    "[+50] BANNED_ACCOUNT_LOGIN: Attempted login while account is banned"
                            + (emp.banReason != null && !emp.banReason.isBlank() ? " (" + emp.banReason + ")" : ""));
            String reason = (emp.banReason != null && !emp.banReason.isBlank())
                    ? " Reason: " + emp.banReason : "";
            return new LoginResult(false, "This account has been banned by an administrator." + reason, emp, true);
        }

        // --- Case 3: account is temporarily restricted by an automated response. ---
        if (emp.isLocked()) {
            recordPlain(emp, username, ip, device, now, 40);
            incidents.createAccessDeniedAlert(emp, emp.username, "LOGIN_BLOCKED_LOCKED",
                    "Blocked login attempt on locked account from " + ip + " using " + device,
                    40, Severity.MEDIUM, ResponseAction.ADMIN_NOTIFIED,
                    "[+40] LOCKED_ACCOUNT_LOGIN: Attempted login while account is temporarily locked");
            return new LoginResult(false, "This account is temporarily restricted for security reasons until "
                    + emp.lockedUntil.format(DateTimeFormatter.ofPattern("HH:mm")) + ". Contact the administrator.", null);
        }

        // --- Case 4: wrong password. The failed attempt is analysed (brute-force detection). ---
        if (password == null || !encoder.matches(password, emp.passwordHash)) {
            Outcome o = analysis.processLogin(emp, false, ip, device, now);
            if (o.action() == ResponseAction.ACCOUNT_BANNED) {
                return new LoginResult(false,
                        "Too many failed attempts. Your account has been automatically banned due to critical risk (score "
                                + o.score() + "/100).", emp, true);
            }
            return new LoginResult(false, o.blocked()
                    ? "Too many failed attempts. The account has been temporarily restricted."
                    : "Invalid username or password.", null);
        }

        // --- Case 5: correct password. Still analysed: this could be a stolen password! ---
        Outcome o = analysis.processLogin(emp, true, ip, device, now);
        if (o.action() == ResponseAction.ACCOUNT_BANNED) {
            return new LoginResult(false,
                    "Login blocked: critical threat detected (risk score " + o.score()
                            + "/100). Your account has been automatically banned.", emp, true);
        }
        if (o.blocked()) {
            return new LoginResult(false,
                    "Login blocked: suspicious behaviour detected. An administrator has been notified.", null);
        }
        return new LoginResult(true, "OK", emp);
    }

    /** Store an attempt without risk analysis (unknown user / already locked or banned account). */
    private void recordPlain(Employee emp, String username, String ip, String device, LocalDateTime ts, int riskScore) {
        LoginRecord rec = new LoginRecord();
        rec.employeeId = emp == null ? null : emp.id;
        rec.username = username == null ? "" : (username.length() > 100 ? username.substring(0, 100) : username);
        rec.timestamp = ts;
        rec.ip = ip;
        rec.device = device;
        rec.success = false;
        rec.riskScore = riskScore;
        loginRepo.save(rec);
    }
}
