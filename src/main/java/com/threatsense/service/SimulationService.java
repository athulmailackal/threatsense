package com.threatsense.service;

import com.threatsense.detection.BehaviourProfileService;
import com.threatsense.detection.UserProfile;
import com.threatsense.model.ActivityType;
import com.threatsense.model.Employee;
import com.threatsense.model.ResponseAction;
import com.threatsense.service.FileCatalog.FileResource;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.*;

/**
 * ATTACK SIMULATION PANEL (for demonstrations).
 *
 * Plays realistic attack scenarios against a demo employee account. The simulated events go
 * through EXACTLY the same pipeline as real ones (ThreatAnalysisService), so the alerts,
 * risk scores and automated responses you see are genuine outputs of the detection engine.
 *
 * Scenarios: NORMAL, BRUTE_FORCE, NIGHT_LOGIN, MASS_DOWNLOAD, COMPROMISED_ACCOUNT
 */
@Service
public class SimulationService {
    private static final String ATTACKER_IP = "203.0.113.45";           // documentation range, never a real host
    private static final String ATTACKER_DEVICE = "Firefox on Kali Linux";

    private final ThreatAnalysisService analysis;
    private final BehaviourProfileService profileService;
    private final Random random = new Random();

    public SimulationService(ThreatAnalysisService analysis, BehaviourProfileService profileService) {
        this.analysis = analysis;
        this.profileService = profileService;
    }

    /** Runs one scenario and returns the step-by-step timeline for the dashboard. */
    public Map<String, Object> run(String scenario, Employee target) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("scenario", scenario);
        result.put("user", target.username);

        if (target.isAdmin()) {
            result.put("error", "Simulations can only target employee accounts.");
            return result;
        }
        if (target.isBanned()) {
            result.put("error", target.username + " is currently banned. Unban the account first.");
            return result;
        }
        if (target.isLocked()) {
            result.put("error", target.username + " is currently locked. Unlock the account first.");
            return result;
        }

        // The user's normal IP / device / hour (used by the "legitimate" parts of the scenarios).
        UserProfile p = profileService.build(target.id, LocalDateTime.now());
        String homeIp = p.knownIps.stream().sorted().findFirst().orElse("10.10.1.20");
        String homeDevice = p.knownDevices.stream().sorted().findFirst().orElse("Chrome on Windows");
        int usualHour = (int) Math.round(p.meanLoginHour) % 24;

        Sim sim = new Sim(target);
        LocalDate today = LocalDate.now();

        switch (scenario) {
            case "NORMAL" -> {
                // Everyday behaviour: usual time, usual device, a couple of own-department files.
                LocalDateTime t = today.atTime(usualHour, random.nextInt(30));
                sim.login(true, homeIp, homeDevice, t, "Normal login (usual time, known device and IP)");
                List<FileResource> own = FileCatalog.forDepartment(target.department);
                for (int i = 0; i < 2 && sim.alive; i++) {
                    sim.file(ActivityType.FILE_VIEW, own.get(i % own.size()), homeIp, homeDevice,
                            t.plusMinutes(2 + i), "Viewed an everyday file");
                }
            }
            case "BRUTE_FORCE" -> {
                // Attacker guesses passwords from an unknown IP: 6 wrong passwords in 30 seconds.
                LocalDateTime t = LocalDateTime.now().minusMinutes(1);
                for (int i = 1; i <= 6 && sim.alive; i++) {
                    sim.login(false, ATTACKER_IP, ATTACKER_DEVICE, t.plusSeconds(i * 5L),
                            "Failed login attempt #" + i + " from unknown IP");
                }
            }
            case "NIGHT_LOGIN" -> {
                // Correct password, known IP, but at ~3 AM from a device never used before.
                LocalDateTime t = today.atTime(2, 10).plusMinutes(random.nextInt(120));
                sim.login(true, homeIp, ATTACKER_DEVICE, t, "Login at night from a new device");
                if (sim.alive) {
                    sim.file(ActivityType.FILE_VIEW, FileCatalog.forDepartment(target.department).get(0),
                            homeIp, ATTACKER_DEVICE, t.plusMinutes(1), "Viewed a file after the night login");
                }
            }
            case "MASS_DOWNLOAD" -> {
                // Insider threat: normal login, then downloads every sensitive file in 2 minutes (data theft).
                LocalDateTime t = today.atTime(13, 0).plusMinutes(random.nextInt(180));
                sim.login(true, homeIp, homeDevice, t, "Normal login (usual device and IP)");
                massDownload(sim, 40, homeIp, homeDevice, t.plusMinutes(1));
            }
            case "COMPROMISED_ACCOUNT" -> {
                // Full attack chain: guess the password, log in from a new place, steal data.
                LocalDateTime t = today.atTime(16, 0).plusMinutes(random.nextInt(90));
                for (int i = 1; i <= 3 && sim.alive; i++) {
                    sim.login(false, homeIp, homeDevice, t.plusSeconds(i * 4L),
                            "Failed login attempt #" + i + " (password guessing)");
                }
                if (sim.alive) {
                    sim.login(true, ATTACKER_IP, ATTACKER_DEVICE, t.plusSeconds(35),
                            "Successful login with the guessed password from unknown IP/device");
                }
                if (sim.alive) massDownload(sim, 30, ATTACKER_IP, ATTACKER_DEVICE, t.plusMinutes(1));
            }
            default -> {
                result.put("error", "Unknown scenario: " + scenario);
                return result;
            }
        }

        result.put("steps", sim.steps);
        result.put("stoppedByResponse", !sim.alive);
        return result;
    }

    /** Download sensitive files one after another, 3 seconds apart, until done or blocked. */
    private void massDownload(Sim sim, int count, String ip, String device, LocalDateTime start) {
        List<FileResource> targets = FileCatalog.sensitiveFiles();
        for (int i = 0; i < count && sim.alive; i++) {
            sim.file(ActivityType.FILE_DOWNLOAD, targets.get(i % targets.size()), ip, device,
                    start.plusSeconds(i * 3L), "Downloaded sensitive file #" + (i + 1));
        }
    }

    /** Small helper that runs events through the pipeline and records the timeline. */
    private class Sim {
        final Employee emp;
        final List<Map<String, Object>> steps = new ArrayList<>();
        boolean alive = true; // becomes false once the automated response blocks the attacker

        Sim(Employee emp) { this.emp = emp; }

        void login(boolean success, String ip, String device, LocalDateTime ts, String label) {
            Outcome o = analysis.processLogin(emp, success, ip, device, ts);
            // Only an account lock/ban prevents further login attempts; SESSION_TERMINATED only blocks once logged in.
            boolean stopped = success ? o.blocked()
                    : (o.action() == ResponseAction.ACCOUNT_LOCKED || o.action() == ResponseAction.ACCOUNT_BANNED);
            record(label, ts, ip, device, o, stopped);
        }

        void file(ActivityType type, FileResource f, String ip, String device, LocalDateTime ts, String label) {
            Outcome o = analysis.processActivity(emp, type, f, ip, device, ts);
            record(label + ": " + f.name(), ts, ip, device, o, o.blocked());
        }

        private void record(String label, LocalDateTime ts, String ip, String device, Outcome o, boolean stopped) {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("time", ts);
            s.put("action", label);
            s.put("ip", ip);
            s.put("device", device);
            s.put("risk", o.score());
            s.put("severity", o.assessment() == null || o.alert() == null ? null : o.assessment().severity());
            s.put("response", o.action());
            steps.add(s);
            if (stopped) {
                alive = false;
                Map<String, Object> stop = new LinkedHashMap<>();
                stop.put("time", ts);
                stop.put("action", "AUTOMATED RESPONSE: " + o.action() + " - the attack was stopped here");
                stop.put("risk", o.score());
                stop.put("severity", o.assessment().severity());
                stop.put("response", o.action());
                steps.add(stop);
            }
        }
    }
}
