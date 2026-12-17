package com.threatsense.detection;

import com.threatsense.model.ActivityType;
import com.threatsense.model.Employee;
import java.time.LocalDateTime;

/**
 * Everything the detection engine needs to know about ONE event (a login or a file action).
 * It is built by ThreatAnalysisService and read by RuleEngine / FeatureVector.
 * "10m" counters are measured in the 10 minutes before (and including) this event.
 */
public class EventContext {
    public EventKind kind;
    public Employee employee;
    public LocalDateTime timestamp;
    public String ip;
    public String device;

    // ---- login events ----
    public boolean loginSuccess;
    /** Failed logins in the last 10 minutes (for a failed login this already includes the current one). */
    public int failedLogins10m;

    // ---- file activity events ----
    public ActivityType activityType;
    public String resourceName;
    public boolean sensitive;
    /** Sensitive file belonging to a department other than the employee's own. */
    public boolean crossDepartment;
    public int fileOps10m;
    public int downloads10m;
    public int sensitiveOps10m;
    public double volumeMb10m;

    /** Short text used in alerts, e.g. "Login (success) from 10.0.0.5 using Chrome on Windows". */
    public String describe() {
        if (kind == EventKind.LOGIN) {
            return "Login (" + (loginSuccess ? "success" : "failed") + ") from " + ip + " using " + device;
        }
        return activityType + " of '" + resourceName + "'" + (sensitive ? " [sensitive]" : "")
                + " from " + ip + " using " + device;
    }

    public String eventType() {
        return kind == EventKind.LOGIN ? (loginSuccess ? "LOGIN_SUCCESS" : "LOGIN_FAILED") : activityType.name();
    }
}
