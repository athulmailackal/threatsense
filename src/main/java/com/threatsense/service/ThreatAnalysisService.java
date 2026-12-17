package com.threatsense.service;

import com.threatsense.detection.*;
import com.threatsense.model.*;
import com.threatsense.repository.ActivityLogRepository;
import com.threatsense.repository.LoginRecordRepository;
import com.threatsense.service.FileCatalog.FileResource;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Set;

/**
 * THE HEART OF THREATSENSE.
 *
 * Every login and every file action ends up here. For each event the pipeline is:
 *
 *   1. build an EventContext       (what happened + counters of the last 10 minutes)
 *   2. build the UserProfile       (what is normal for this employee)         -> BehaviourProfileService
 *   3. run the rules               (known suspicious patterns)                -> RuleEngine
 *   4. score with Isolation Forest (statistically unusual behaviour)          -> AnomalyDetectionService
 *   5. combine into risk score     (0-100 + LOW/MEDIUM/HIGH/CRITICAL)         -> RiskScoringService
 *   6. if score >= threshold: create alert + apply automated response         -> IncidentService / ResponseService
 *   7. store the event with its score and feature vector (for future learning)
 *
 * The event is stored AFTER analysis, so it never influences its own profile.
 */
@Service
public class ThreatAnalysisService {
    private final LoginRecordRepository loginRepo;
    private final ActivityLogRepository activityRepo;
    private final BehaviourProfileService profileService;
    private final RuleEngine ruleEngine;
    private final AnomalyDetectionService anomalyService;
    private final RiskScoringService riskService;
    private final IncidentService incidentService;
    private final ResponseService responseService;

    public ThreatAnalysisService(LoginRecordRepository loginRepo, ActivityLogRepository activityRepo,
                                 BehaviourProfileService profileService, RuleEngine ruleEngine,
                                 AnomalyDetectionService anomalyService, RiskScoringService riskService,
                                 IncidentService incidentService, ResponseService responseService) {
        this.loginRepo = loginRepo;
        this.activityRepo = activityRepo;
        this.profileService = profileService;
        this.ruleEngine = ruleEngine;
        this.anomalyService = anomalyService;
        this.riskService = riskService;
        this.incidentService = incidentService;
        this.responseService = responseService;
    }

    // =====================================================================
    //  LOGIN EVENTS
    // =====================================================================

    /**
     * Analyse a login attempt for a KNOWN employee (the password check was already done by AuthService).
     *
     * @param success whether the password was correct
     * @param ts      time of the event (normally "now"; the simulation panel passes other times)
     */
    public Outcome processLogin(Employee emp, boolean success, String ip, String device, LocalDateTime ts) {
        // ---- 1. build the context ----
        EventContext c = new EventContext();
        c.kind = EventKind.LOGIN;
        c.employee = emp;
        c.timestamp = ts;
        c.ip = ip;
        c.device = device;
        c.loginSuccess = success;
        LocalDateTime failureWindowStart = ts.minusMinutes(10);
        if (emp.unbannedAt != null && emp.unbannedAt.isAfter(failureWindowStart) && !emp.unbannedAt.isAfter(ts)) {
            failureWindowStart = emp.unbannedAt;
        }
        long priorFailures = loginRepo.countByEmployeeIdAndSuccessFalseAndTimestampBetween(
                emp.id, failureWindowStart, ts);
        c.failedLogins10m = (int) priorFailures + (success ? 0 : 1); // a failed login counts itself

        // ---- 2. learn what is normal for this user ----
        UserProfile profile = profileService.build(emp.id, ts);
        double[] features = FeatureVector.build(c, profile);

        LoginRecord rec = new LoginRecord();
        rec.employeeId = emp.id;
        rec.username = emp.username;
        rec.timestamp = ts;
        rec.ip = ip;
        rec.device = device;
        rec.success = success;
        rec.features = FeatureVector.serialize(features);

        // One or two wrong passwords are just typos: store the event, do not analyse it.
        if (!success && c.failedLogins10m < 3) {
            rec.riskScore = 0;
            loginRepo.save(rec);
            return new Outcome(null, null, null);
        }

        // ---- 3-6. rules + machine learning + score + alert + response ----
        Outcome outcome = evaluate(c, profile, features, true);

        // ---- 7. store the event together with its risk score ----
        rec.riskScore = outcome.score();
        loginRepo.save(rec);
        return outcome;
    }

    // =====================================================================
    //  FILE ACTIVITY EVENTS
    // =====================================================================

    /** Analyse one file operation (view / download / upload / delete) of an employee. */
    public Outcome processActivity(Employee emp, ActivityType type, FileResource file,
                                   String ip, String device, LocalDateTime ts) {
        // ---- 1. context: count what the user did in the last 10 minutes (including this action) ----
        List<ActivityLog> recent = activityRepo.findByEmployeeIdAndTimestampBetween(
                emp.id, ts.minusMinutes(10), ts);

        EventContext c = new EventContext();
        c.kind = EventKind.ACTIVITY;
        c.employee = emp;
        c.timestamp = ts;
        c.ip = ip;
        c.device = device;
        c.activityType = type;
        c.resourceName = file.name();
        c.sensitive = file.sensitive();
        c.crossDepartment = file.sensitive() && !file.department().equals("All")
                && !file.department().equals(emp.department);

        c.fileOps10m = recent.size() + 1;
        c.downloads10m = (int) recent.stream().filter(a -> a.type == ActivityType.FILE_DOWNLOAD).count()
                + (type == ActivityType.FILE_DOWNLOAD ? 1 : 0);
        c.sensitiveOps10m = (int) recent.stream().filter(a -> a.sensitive).count() + (file.sensitive() ? 1 : 0);
        c.volumeMb10m = (recent.stream().mapToLong(a -> a.sizeKb).sum() + file.sizeKb()) / 1024.0;

        // ---- 2-6. profile, rules, ML, score, alert, response ----
        UserProfile profile = profileService.build(emp.id, ts);
        double[] features = FeatureVector.build(c, profile);
        Outcome outcome = evaluate(c, profile, features, true);

        // ---- 7. store the event ----
        ActivityLog log = new ActivityLog();
        log.employeeId = emp.id;
        log.username = emp.username;
        log.timestamp = ts;
        log.type = type;
        log.resourceName = file.name();
        log.sensitive = file.sensitive();
        log.sizeKb = file.sizeKb();
        log.ip = ip;
        log.device = device;
        log.riskScore = outcome.score();
        log.features = FeatureVector.serialize(features);
        activityRepo.save(log);
        return outcome;
    }

    // =====================================================================
    //  SHARED PIPELINE (steps 3-6)
    // =====================================================================

    private Outcome evaluate(EventContext c, UserProfile profile, double[] features, boolean mayAlert) {
        // Step 3: rule-based detection
        List<Finding> ruleFindings = ruleEngine.evaluate(c, profile);

        // Step 4: Isolation Forest (raw score -> risk points -> human explanation)
        double mlScore = anomalyService.score(features);
        int mlPoints = anomalyService.points(mlScore);
        Finding mlFinding = anomalyService.explain(mlScore, mlPoints, features);

        // Step 5: combine into a single risk score and severity
        RiskAssessment assessment = riskService.assess(ruleFindings, mlScore, mlPoints, mlFinding);

        // Step 6: alert + automated response (only when the risk is high enough)
        if (!mayAlert || assessment.totalScore() < riskService.alertThreshold()) {
            return new Outcome(assessment, null, null);
        }
        ResponseAction action = responseService.respond(c.employee, assessment.severity(), assessment.totalScore());
        SecurityAlert alert = incidentService.createAlert(c, assessment, action);
        return new Outcome(assessment, alert, action);
    }
}
