package com.threatsense.service;

import com.threatsense.detection.AnomalyDetectionService;
import com.threatsense.detection.FeatureVector;
import com.threatsense.detection.UserProfile;
import com.threatsense.model.*;
import com.threatsense.repository.*;
import com.threatsense.service.FileCatalog.FileResource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.*;

/**
 * Runs once at start-up.
 *
 *  1. If the database is empty: creates demo accounts and 30 days of NORMAL behaviour history
 *     (logins at habitual times from habitual IPs/devices, everyday file access). This history is
 *     what the User Behaviour Analytics module learns from and what the Isolation Forest trains on.
 *  2. Trains the Isolation Forest.
 *
 * Demo accounts:   admin / Admin@123      (administrator)
 *                  alice, bob, carol, dave / Pass@123   (employees)
 */
@Component
public class DataSeeder implements CommandLineRunner {
    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);

    /** Habits of one demo employee. */
    private record Persona(String username, String fullName, String department,
                           double usualHour, String officeIp, String homeIp, String ownDevice) { }

    private static final List<Persona> PERSONAS = List.of(
            new Persona("alice", "Alice Fernandes", "Finance", 9.5, "10.10.1.21", "49.37.12.80", "Edge on Windows"),
            new Persona("bob", "Bob Kumar", "Engineering", 10.0, "10.10.2.34", "106.51.44.9", "Firefox on Windows"),
            new Persona("carol", "Carol D'Souza", "HR", 9.0, "10.10.3.12", "157.45.88.3", "Safari on macOS"),
            new Persona("dave", "Dave Reddy", "Sales", 11.0, "10.10.4.57", "117.200.6.21", "Chrome on Android"));

    /** Common desktop browsers: so that a real login from the evaluator's own laptop is not instantly "new". */
    private static final List<String> COMMON_DEVICES = List.of("Chrome on Windows", "Chrome on macOS", "Chrome on Linux");
    /** Browsers connecting to localhost report one of these addresses. */
    private static final List<String> LOCAL_IPS = List.of("127.0.0.1", "0:0:0:0:0:0:0:1");

    private final EmployeeRepository employeeRepo;
    private final LoginRecordRepository loginRepo;
    private final ActivityLogRepository activityRepo;
    private final SecurityAlertRepository alertRepo;
    private final PasswordEncoder encoder;
    private final AnomalyDetectionService anomaly;

    @Value("${threatsense.seed.enabled:true}")
    private boolean seedEnabled;

    public DataSeeder(EmployeeRepository employeeRepo, LoginRecordRepository loginRepo,
                      ActivityLogRepository activityRepo, SecurityAlertRepository alertRepo,
                      PasswordEncoder encoder, AnomalyDetectionService anomaly) {
        this.employeeRepo = employeeRepo;
        this.loginRepo = loginRepo;
        this.activityRepo = activityRepo;
        this.alertRepo = alertRepo;
        this.encoder = encoder;
        this.anomaly = anomaly;
    }

    @Override
    public void run(String... args) {
        // Seed when there is no history yet (also repairs a half-seeded database from an earlier failed start).
        if (seedEnabled && loginRepo.count() == 0) {
            log.info("No behaviour history found: creating demo users and 30 days of history ...");
            if (employeeRepo.count() == 0) createUsers();
            Random rnd = new Random(42); // fixed seed = same demo data on every machine
            for (Persona p : PERSONAS) {
                generateHistory(p, employeeRepo.findByUsername(p.username()).orElseThrow(), rnd);
            }
            if (alertRepo.count() == 0) createSampleIncidents();
        }
        anomaly.train(); // learn from whatever history is in the database
    }

    // ------------------------------------------------------------------
    private void createUsers() {
        Employee admin = new Employee();
        admin.username = "admin";
        admin.fullName = "Security Administrator";
        admin.department = "Security";
        admin.role = Role.ADMIN;
        admin.passwordHash = encoder.encode("Admin@123");
        employeeRepo.save(admin);

        for (Persona p : PERSONAS) {
            Employee e = new Employee();
            e.username = p.username();
            e.fullName = p.fullName();
            e.department = p.department();
            e.role = Role.EMPLOYEE;
            e.passwordHash = encoder.encode("Pass@123");
            employeeRepo.save(e);
        }
    }

    /** 30 days of ordinary working days for one persona. */
    private void generateHistory(Persona p, Employee emp, Random rnd) {
        List<String> devices = new ArrayList<>(COMMON_DEVICES);
        devices.add(p.ownDevice());
        List<LoginRecord> logins = new ArrayList<>();
        List<ActivityLog> activities = new ArrayList<>();
        List<FileResource> ownFiles = FileCatalog.forDepartment(p.department());

        for (int daysAgo = 30; daysAgo >= 1; daysAgo--) {
            LocalDate day = LocalDate.now().minusDays(daysAgo);
            if (day.getDayOfWeek().getValue() >= 6) continue; // no weekends

            // --- the login: around the usual hour (+/- ~40 min), usually from the office with the main device ---
            double hour = Math.max(7, Math.min(20, p.usualHour() + rnd.nextGaussian() * 0.7));
            LocalDateTime loginTime = day.atTime((int) hour, (int) ((hour % 1) * 60));
            String ip = rnd.nextDouble() < 0.85 ? p.officeIp()
                    : (rnd.nextBoolean() ? p.homeIp() : LOCAL_IPS.get(rnd.nextInt(LOCAL_IPS.size())));
            String device = rnd.nextDouble() < 0.6 ? devices.get(devices.size() - 1) : devices.get(rnd.nextInt(devices.size()));

            // Occasionally a typo in the password just before logging in.
            if (rnd.nextDouble() < 0.08) {
                logins.add(login(emp, loginTime.minusMinutes(1), ip, device, false, hourDev(hour, p), 1));
            }
            logins.add(login(emp, loginTime, ip, device, true, hourDev(hour, p), 0));

            // --- file work: 2-6 operations, and on ~10% of days a busier day with up to 9 ---
            int ops = rnd.nextDouble() < 0.10 ? 5 + rnd.nextInt(5) : 2 + rnd.nextInt(5);
            int sensitiveSoFar = 0;
            double volumeMb = 0;
            for (int i = 1; i <= ops; i++) {
                FileResource f = ownFiles.get(rnd.nextInt(ownFiles.size()));
                ActivityType type = rnd.nextDouble() < 0.6 ? ActivityType.FILE_VIEW
                        : rnd.nextDouble() < 0.75 ? ActivityType.FILE_DOWNLOAD : ActivityType.FILE_UPLOAD;
                LocalDateTime t = loginTime.plusMinutes(1 + i); // all ops within a few minutes of login
                if (f.sensitive()) sensitiveSoFar++;
                volumeMb += f.sizeKb() / 1024.0;

                ActivityLog a = new ActivityLog();
                a.employeeId = emp.id;
                a.username = emp.username;
                a.timestamp = t;
                a.type = type;
                a.resourceName = f.name();
                a.sensitive = f.sensitive();
                a.sizeKb = f.sizeKb();
                a.ip = ip;
                a.device = device;
                a.riskScore = 0;
                // Same 8 features the live pipeline would compute for this event (see FeatureVector).
                a.features = FeatureVector.serialize(new double[]{
                        hourDev(hour, p), 0, 0, 0, 0, i, sensitiveSoFar, volumeMb});
                activities.add(a);
            }
        }
        loginRepo.saveAll(logins);
        activityRepo.saveAll(activities);
    }

    private LoginRecord login(Employee emp, LocalDateTime t, String ip, String device, boolean ok,
                              double hourDev, int failed) {
        LoginRecord l = new LoginRecord();
        l.employeeId = emp.id;
        l.username = emp.username;
        l.timestamp = t;
        l.ip = ip;
        l.device = device;
        l.success = ok;
        l.riskScore = 0;
        l.features = FeatureVector.serialize(new double[]{hourDev, 0, 0, 0, failed, 0, 0, 0});
        return l;
    }

    private double hourDev(double hour, Persona p) {
        return UserProfile.circularDiff(hour, p.usualHour());
    }

    /** A few historical incidents so the dashboard charts are not empty on the first start. */
    private void createSampleIncidents() {
        Object[][] samples = {
                // user, daysAgo, hour, event, score, severity, response, status, reasons
                {"bob", 6, 23, "LOGIN_SUCCESS", 48, Severity.MEDIUM, ResponseAction.ADMIN_NOTIFIED, IncidentStatus.FALSE_POSITIVE,
                        "[+20] UNUSUAL_TIME: login far from usual hours\n[+10] OFF_HOURS_ACCESS: access during off-hours\n[+15] NEW_IP: IP never seen before"},
                {"dave", 4, 14, "FILE_DOWNLOAD", 67, Severity.HIGH, ResponseAction.SESSION_TERMINATED, IncidentStatus.RESOLVED,
                        "[+25] MASS_DOWNLOAD: 12 files downloaded within 10 minutes\n[+20] SENSITIVE_FILE_BURST: 4 sensitive files\n[+15] CROSS_DEPARTMENT_SENSITIVE: other department\n[+7] ML_ANOMALY: Isolation Forest"},
                {"alice", 3, 3, "LOGIN_SUCCESS", 34, Severity.MEDIUM, ResponseAction.ADMIN_NOTIFIED, IncidentStatus.RESOLVED,
                        "[+20] UNUSUAL_TIME: login far from usual hours\n[+10] OFF_HOURS_ACCESS: access during off-hours\n[+4] ML_ANOMALY: Isolation Forest"},
                {"carol", 2, 11, "LOGIN_FAILED", 35, Severity.MEDIUM, ResponseAction.ADMIN_NOTIFIED, IncidentStatus.INVESTIGATING,
                        "[+20] REPEATED_FAILED_LOGINS: 3 failed login attempts within 10 minutes\n[+15] ML_ANOMALY: Isolation Forest"},
                {"dave", 1, 2, "LOGIN_SUCCESS", 91, Severity.CRITICAL, ResponseAction.ACCOUNT_LOCKED, IncidentStatus.INVESTIGATING,
                        "[+35] REPEATED_FAILED_LOGINS: 6 failed attempts\n[+25] LOGIN_AFTER_FAILURES\n[+20] UNUSUAL_TIME\n[+10] OFF_HOURS_ACCESS\n[+15] NEW_IP"},
        };
        for (Object[] s : samples) {
            Employee e = employeeRepo.findByUsername((String) s[0]).orElseThrow();
            SecurityAlert a = new SecurityAlert();
            a.employeeId = e.id;
            a.username = e.username;
            a.fullName = e.fullName;
            a.createdAt = LocalDate.now().minusDays((int) s[1]).atTime((int) s[2], 15);
            a.updatedAt = a.createdAt;
            a.eventType = (String) s[3];
            a.description = "Sample historical incident (demo data)";
            a.riskScore = (int) s[4];
            a.ruleScore = (int) s[4];
            a.severity = (Severity) s[5];
            a.responseAction = (ResponseAction) s[6];
            a.status = (IncidentStatus) s[7];
            a.reasons = (String) s[8];
            a.acknowledged = a.status != IncidentStatus.INVESTIGATING;
            alertRepo.save(a);
        }
    }
}
