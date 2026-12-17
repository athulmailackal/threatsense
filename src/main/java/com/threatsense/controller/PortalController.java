package com.threatsense.controller;

import com.threatsense.model.ActivityLog;
import com.threatsense.model.ActivityType;
import com.threatsense.model.Employee;
import com.threatsense.repository.ActivityLogRepository;
import com.threatsense.service.ClientInfo;
import com.threatsense.service.FileCatalog;
import com.threatsense.service.FileCatalog.FileResource;
import com.threatsense.service.Outcome;
import com.threatsense.service.ThreatAnalysisService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * Employee portal API. Every file action performed here is monitored:
 * it is converted into an event and analysed by ThreatAnalysisService.
 */
@RestController
@RequestMapping("/api/portal")
public class PortalController {
    private final ThreatAnalysisService analysis;
    private final ActivityLogRepository activityRepo;

    public PortalController(ThreatAnalysisService analysis, ActivityLogRepository activityRepo) {
        this.analysis = analysis;
        this.activityRepo = activityRepo;
    }

    /** List of company files the employee can work with. */
    @GetMapping("/files")
    public List<FileResource> files() {
        return FileCatalog.all();
    }

    /** The employee's own last 20 actions. */
    @GetMapping("/activity")
    public List<ActivityLog> myActivity(HttpServletRequest request) {
        Employee emp = (Employee) request.getAttribute("employee");
        return activityRepo.findTop20ByEmployeeIdOrderByTimestampDesc(emp.id);
    }

    /**
     * Perform a file operation. action = view | download | upload | delete
     * If the security system decides the behaviour is too risky, the operation is refused (403).
     */
    @PostMapping("/files/{id}/{action}")
    public ResponseEntity<?> access(@PathVariable int id, @PathVariable String action, HttpServletRequest request) {
        Employee emp = (Employee) request.getAttribute("employee");

        FileResource file = FileCatalog.find(id)
                .orElseThrow(() -> new IllegalArgumentException("File not found"));
        ActivityType type = switch (action.toLowerCase()) {
            case "view" -> ActivityType.FILE_VIEW;
            case "download" -> ActivityType.FILE_DOWNLOAD;
            case "upload" -> ActivityType.FILE_UPLOAD;
            case "delete" -> ActivityType.FILE_DELETE;
            default -> throw new IllegalArgumentException("Unknown action: " + action);
        };

        // Analyse the action: rules + Isolation Forest + risk score + alert + automated response.
        Outcome outcome = analysis.processActivity(emp, type, file,
                ClientInfo.ip(request), ClientInfo.device(request), LocalDateTime.now());

        if (outcome.blocked()) {
            request.getSession().invalidate();
            boolean banned = outcome.action() == com.threatsense.model.ResponseAction.ACCOUNT_BANNED;
            return ResponseEntity.status(403).body(Map.of(
                    "error", banned
                            ? "Action blocked: critical threat detected (risk score " + outcome.score()
                            + "). Your account has been automatically banned and you have been signed out."
                            : "Action blocked: unusual activity was detected on your account. "
                            + "You have been signed out and an administrator has been notified.",
                    "terminated", true,
                    "banned", banned));
        }
        // The employee is deliberately NOT told the risk score (it would help an attacker tune their behaviour).
        return ResponseEntity.ok(Map.of("status", "OK", "message", type + " completed: " + file.name()));
    }
}
