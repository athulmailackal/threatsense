package com.threatsense.controller;

import com.threatsense.detection.AnomalyDetectionService;
import com.threatsense.detection.BehaviourProfileService;
import com.threatsense.detection.UserProfile;
import com.threatsense.model.*;
import com.threatsense.repository.ActivityLogRepository;
import com.threatsense.repository.EmployeeRepository;
import com.threatsense.repository.SecurityAlertRepository;
import com.threatsense.service.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.*;

/**
 * Administrator API: incident management, user management, ML model, simulation and reports.
 * (Access is restricted to ADMIN by AuthInterceptor.)
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {
    public record AlertUpdate(String status, String notes) { }
    public record SimulationRequest(String scenario, String username) { }
    public record BanRequest(String reason) { }
    public record AppealDecision(String notes) { }

    private final IncidentService incidents;
    private final EmployeeRepository employeeRepo;
    private final SecurityAlertRepository alertRepo;
    private final ActivityLogRepository activityRepo;
    private final BehaviourProfileService profileService;
    private final ResponseService responseService;
    private final AppealService appealService;
    private final AnomalyDetectionService anomaly;
    private final SimulationService simulation;
    private final StatsService stats;

    public AdminController(IncidentService incidents, EmployeeRepository employeeRepo,
                           SecurityAlertRepository alertRepo, ActivityLogRepository activityRepo,
                           BehaviourProfileService profileService, ResponseService responseService,
                           AppealService appealService, AnomalyDetectionService anomaly,
                           SimulationService simulation, StatsService stats) {
        this.incidents = incidents;
        this.employeeRepo = employeeRepo;
        this.alertRepo = alertRepo;
        this.activityRepo = activityRepo;
        this.profileService = profileService;
        this.responseService = responseService;
        this.appealService = appealService;
        this.anomaly = anomaly;
        this.simulation = simulation;
        this.stats = stats;
    }

    // ------------------------- alerts / incidents -------------------------

    /** List alerts, optionally filtered by ?status=OPEN and/or ?severity=HIGH. */
    @GetMapping("/alerts")
    public List<SecurityAlert> alerts(@RequestParam(required = false) String status,
                                      @RequestParam(required = false) String severity) {
        return incidents.list(parseStatus(status), parseSeverity(severity));
    }

    @GetMapping("/alerts/unread-count")
    public Map<String, Long> unread() {
        return Map.of(
                "unread", incidents.unreadCount(),
                "pendingAppeals", appealService.pendingCount());
    }

    @PostMapping("/alerts/ack-all")
    public Map<String, String> ackAll() {
        incidents.acknowledgeAll();
        return Map.of("status", "ok");
    }

    /** Change the status and/or notes of an incident. */
    @PutMapping("/alerts/{id}")
    public SecurityAlert update(@PathVariable Long id, @RequestBody AlertUpdate body) {
        return incidents.update(id, parseStatus(body.status()), body.notes());
    }

    @PostMapping("/alerts/{id}/ack")
    public Map<String, String> ack(@PathVariable Long id) {
        incidents.acknowledge(id);
        return Map.of("status", "ok");
    }

    // ------------------------- users -------------------------

    /** All accounts with their lock state and alert statistics. */
    @GetMapping("/users")
    public List<Map<String, Object>> users() {
        List<SecurityAlert> alerts = alertRepo.findAll();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Employee e : employeeRepo.findAll()) {
            List<SecurityAlert> mine = alerts.stream().filter(a -> e.id.equals(a.employeeId)).toList();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.id);
            m.put("username", e.username);
            m.put("fullName", e.fullName);
            m.put("department", e.department);
            m.put("role", e.role);
            m.put("locked", e.isLocked());
            m.put("lockedUntil", e.lockedUntil);
            m.put("banned", e.isBanned());
            m.put("bannedAt", e.bannedAt);
            m.put("banReason", e.banReason);
            m.put("alerts", mine.size());
            m.put("maxRisk", mine.stream().mapToInt(a -> a.riskScore).max().orElse(0));
            out.add(m);
        }
        return out;
    }

    /** Lift an automatic restriction (e.g. after investigating a false positive). */
    @PostMapping("/users/{id}/unlock")
    public Map<String, String> unlock(@PathVariable Long id) {
        Employee e = employeeRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("User not found"));
        responseService.unlock(e);
        return Map.of("status", "unlocked");
    }

    /** Permanently ban a user account and terminate any active sessions. */
    @PostMapping("/users/{id}/ban")
    public Map<String, String> ban(@PathVariable Long id, @RequestBody(required = false) BanRequest body) {
        Employee e = employeeRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("User not found"));
        responseService.ban(e, body == null ? null : body.reason());
        return Map.of("status", "banned");
    }

    /** Lift an administrator ban on a user account. */
    @PostMapping("/users/{id}/unban")
    public Map<String, String> unban(@PathVariable Long id) {
        Employee e = employeeRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("User not found"));
        responseService.unban(e);
        return Map.of("status", "unbanned");
    }

    // ------------------------- ban appeals -------------------------

    /** List ban appeals, optionally filtered by ?status=PENDING|APPROVED|REJECTED. */
    @GetMapping("/appeals")
    public List<BanAppeal> appeals(@RequestParam(required = false) String status) {
        return appealService.list(parseAppealStatus(status));
    }

    /** Approve a pending appeal and unban the user account. */
    @PostMapping("/appeals/{id}/approve")
    public BanAppeal approveAppeal(@PathVariable Long id,
                                   @RequestBody(required = false) AppealDecision body,
                                   HttpServletRequest request) {
        Employee admin = (Employee) request.getAttribute("employee");
        return appealService.approve(id, body == null ? null : body.notes(), admin);
    }

    /** Reject a pending appeal (the user remains banned). */
    @PostMapping("/appeals/{id}/reject")
    public BanAppeal rejectAppeal(@PathVariable Long id,
                                  @RequestBody(required = false) AppealDecision body,
                                  HttpServletRequest request) {
        Employee admin = (Employee) request.getAttribute("employee");
        return appealService.reject(id, body == null ? null : body.notes(), admin);
    }

    /** The learned behaviour profile of one employee (User Behaviour Analytics view). */
    @GetMapping("/users/{id}/profile")
    public Map<String, Object> profile(@PathVariable Long id) {
        Employee e = employeeRepo.findById(id).orElseThrow(() -> new IllegalArgumentException("User not found"));
        UserProfile p = profileService.build(e.id, LocalDateTime.now());

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("username", e.username);
        m.put("fullName", e.fullName);
        m.put("department", e.department);
        m.put("trustedLogins", p.trustedLogins);
        m.put("trustedActivities", p.trustedActivities);
        m.put("usualLoginHour", String.format("%02d:%02d", (int) p.meanLoginHour, (int) ((p.meanLoginHour % 1) * 60)));
        m.put("loginHourSpread", Math.round(p.stdLoginHour * 10) / 10.0);
        m.put("avgDownloadsPerDay", Math.round(p.avgDownloadsPerDay * 10) / 10.0);
        m.put("knownIps", new TreeSet<>(p.knownIps));
        m.put("knownDevices", new TreeSet<>(p.knownDevices));
        m.put("recentAlerts", alertRepo.findByEmployeeIdOrderByCreatedAtDesc(e.id).stream().limit(5).toList());
        m.put("recentActivity", activityRepo.findTop20ByEmployeeIdOrderByTimestampDesc(e.id).stream().limit(8).toList());
        return m;
    }

    // ------------------------- machine learning model -------------------------

    @GetMapping("/model")
    public Map<String, Object> model() { return anomaly.info(); }

    @PostMapping("/model/retrain")
    public Map<String, Object> retrain() {
        boolean ok = anomaly.train();
        Map<String, Object> info = new LinkedHashMap<>(anomaly.info());
        info.put("retrained", ok);
        return info;
    }

    // ------------------------- simulation -------------------------

    @PostMapping("/simulate")
    public Map<String, Object> simulate(@RequestBody SimulationRequest body) {
        Employee target = employeeRepo.findByUsername(body.username())
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
        return simulation.run(body.scenario(), target);
    }

    // ------------------------- reports -------------------------

    /** Download the incident report as a CSV file (opens in Excel). */
    @GetMapping("/reports/alerts.csv")
    public ResponseEntity<String> csv(@RequestParam(required = false) String status,
                                      @RequestParam(required = false) String severity) {
        String body = incidents.toCsv(incidents.list(parseStatus(status), parseSeverity(severity)));
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=threatsense-report.csv")
                .contentType(MediaType.parseMediaType("text/csv; charset=UTF-8"))
                .body(body);
    }

    /** Data for the printable summary report. */
    @GetMapping("/reports/summary")
    public Map<String, Object> reportSummary() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("generatedAt", LocalDateTime.now());
        m.put("summary", stats.summary());
        m.put("charts", stats.charts());
        m.put("topIncidents", incidents.list(null, null).stream()
                .sorted(Comparator.comparingInt((SecurityAlert a) -> a.riskScore).reversed())
                .limit(10).toList());
        m.put("model", anomaly.info());
        return m;
    }

    // ------------------------- helpers -------------------------

    private static IncidentStatus parseStatus(String s) {
        return s == null || s.isBlank() ? null : IncidentStatus.valueOf(s.toUpperCase());
    }

    private static Severity parseSeverity(String s) {
        return s == null || s.isBlank() ? null : Severity.valueOf(s.toUpperCase());
    }

    private static AppealStatus parseAppealStatus(String s) {
        return s == null || s.isBlank() ? null : AppealStatus.valueOf(s.toUpperCase());
    }
}
