package com.threatsense.service;

import com.threatsense.detection.AnomalyDetectionService;
import com.threatsense.model.*;
import com.threatsense.repository.*;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

/** Numbers and chart data for the admin dashboard (rendered with Chart.js in the browser). */
@Service
public class StatsService {
    private final EmployeeRepository employeeRepo;
    private final LoginRecordRepository loginRepo;
    private final ActivityLogRepository activityRepo;
    private final SecurityAlertRepository alertRepo;
    private final BanAppealRepository appealRepo;
    private final AnomalyDetectionService anomaly;

    public StatsService(EmployeeRepository employeeRepo, LoginRecordRepository loginRepo,
                        ActivityLogRepository activityRepo, SecurityAlertRepository alertRepo,
                        BanAppealRepository appealRepo, AnomalyDetectionService anomaly) {
        this.employeeRepo = employeeRepo;
        this.loginRepo = loginRepo;
        this.activityRepo = activityRepo;
        this.alertRepo = alertRepo;
        this.appealRepo = appealRepo;
        this.anomaly = anomaly;
    }

    /** The KPI tiles at the top of the dashboard. */
    public Map<String, Object> summary() {
        LocalDateTime dayAgo = LocalDateTime.now().minusHours(24);
        List<Employee> allEmployees = employeeRepo.findAll();
        List<LoginRecord> logins24 = loginRepo.findByTimestampAfter(dayAgo);
        List<SecurityAlert> openAlerts = alertRepo.findByStatusOrderByCreatedAtDesc(IncidentStatus.OPEN);

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("employees", (long) allEmployees.size());
        m.put("logins24h", logins24.stream().filter(l -> l.success).count());
        m.put("failedLogins24h", logins24.stream().filter(l -> !l.success).count());
        m.put("totalAlerts", alertRepo.count());
        m.put("openIncidents", alertRepo.countByStatus(IncidentStatus.OPEN));
        m.put("investigating", alertRepo.countByStatus(IncidentStatus.INVESTIGATING));
        m.put("criticalOpen", openAlerts.stream().filter(a -> a.severity == Severity.CRITICAL).count());
        m.put("highOpen", openAlerts.stream().filter(a -> a.severity == Severity.HIGH).count());
        m.put("unread", alertRepo.countByAcknowledgedFalse());
        m.put("lockedAccounts", allEmployees.stream().filter(Employee::isLocked).count());
        m.put("bannedAccounts", allEmployees.stream().filter(Employee::isBanned).count());
        m.put("pendingAppeals", appealRepo.countByStatus(AppealStatus.PENDING));
        m.put("modelReady", anomaly.isReady());
        return m;
    }

    /** Data series for the five dashboard charts. */
    public Map<String, Object> charts() {
        LocalDateTime weekAgo = LocalDateTime.now().minusDays(7);
        List<SecurityAlert> alerts = alertRepo.findAll();
        Map<String, Object> out = new LinkedHashMap<>();

        // Chart 1: alerts by severity (doughnut)
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) bySeverity.put(s.name(), 0L);
        alerts.forEach(a -> bySeverity.merge(a.severity.name(), 1L, Long::sum));
        out.put("severity", bySeverity);

        // Chart 2: alerts per day, last 7 days (stacked bar by severity)
        List<String> days = new ArrayList<>();
        Map<String, List<Long>> perSeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) perSeverity.put(s.name(), new ArrayList<>());
        for (int i = 6; i >= 0; i--) {
            LocalDate d = LocalDate.now().minusDays(i);
            days.add(d.toString());
            for (Severity s : Severity.values()) {
                perSeverity.get(s.name()).add(alerts.stream()
                        .filter(a -> a.severity == s && a.createdAt.toLocalDate().equals(d)).count());
            }
        }
        out.put("alertDays", days);
        out.put("alertsPerDay", perSeverity);

        // Chart 3: logins by hour of day, last 7 days (successful vs failed)
        long[] ok = new long[24];
        long[] failed = new long[24];
        for (LoginRecord l : loginRepo.findByTimestampAfter(weekAgo)) {
            if (l.success) ok[l.timestamp.getHour()]++; else failed[l.timestamp.getHour()]++;
        }
        out.put("loginsOk", ok);
        out.put("loginsFailed", failed);

        // Chart 4: file activity by type, last 7 days
        Map<String, Long> byType = new LinkedHashMap<>();
        for (ActivityType t : ActivityType.values()) byType.put(t.name(), 0L);
        activityRepo.findByTimestampAfter(weekAgo).forEach(a -> byType.merge(a.type.name(), 1L, Long::sum));
        out.put("activityTypes", byType);

        // Chart 5: riskiest users (highest risk score seen in an alert)
        Map<String, Integer> maxRisk = new HashMap<>();
        alerts.forEach(a -> maxRisk.merge(a.username, a.riskScore, Math::max));
        Map<String, Integer> top = maxRisk.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                .limit(6)
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue,
                        (a, b) -> a, LinkedHashMap::new));
        out.put("topRiskyUsers", top);
        return out;
    }

    /** Merged, newest-first feed of recent logins and file actions (the "Activity Monitor" tab). */
    public List<Map<String, Object>> recentActivity() {
        List<Map<String, Object>> feed = new ArrayList<>();
        for (LoginRecord l : loginRepo.findTop50ByOrderByTimestampDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("time", l.timestamp);
            m.put("user", l.username);
            m.put("type", l.success ? "LOGIN_SUCCESS" : "LOGIN_FAILED");
            m.put("detail", "");
            m.put("ip", l.ip);
            m.put("device", l.device);
            m.put("risk", l.riskScore);
            feed.add(m);
        }
        for (ActivityLog a : activityRepo.findTop50ByOrderByTimestampDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("time", a.timestamp);
            m.put("user", a.username);
            m.put("type", a.type.name());
            m.put("detail", a.resourceName + (a.sensitive ? " (sensitive)" : ""));
            m.put("ip", a.ip);
            m.put("device", a.device);
            m.put("risk", a.riskScore);
            feed.add(m);
        }
        feed.sort((x, y) -> ((LocalDateTime) y.get("time")).compareTo((LocalDateTime) x.get("time")));
        return feed.size() > 80 ? feed.subList(0, 80) : feed;
    }
}
