package com.threatsense.detection;

import com.threatsense.model.ActivityType;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * RULE-BASED ANOMALY DETECTION (step 2 of the pipeline).
 *
 * Each rule looks at the event (EventContext) and the learned profile (UserProfile) and, when it
 * matches, returns a Finding with a weight (points). The weights are added together by
 * RiskScoringService. Rules catch KNOWN patterns; the Isolation Forest catches UNKNOWN ones.
 */
@Component
public class RuleEngine {

    public List<Finding> evaluate(EventContext c, UserProfile p) {
        List<Finding> findings = new ArrayList<>();
        boolean login = c.kind == EventKind.LOGIN;

        // ---------- Rule group A: authentication ----------

        // A1. Repeated failed logins (brute force / password guessing). 3 fails = 20 pts, +5 per extra, max 40.
        if (c.failedLogins10m >= 3) {
            int pts = Math.min(40, 20 + (c.failedLogins10m - 3) * 5);
            findings.add(new Finding("REPEATED_FAILED_LOGINS", pts,
                    c.failedLogins10m + " failed login attempts within 10 minutes"));
        }

        // A2. A successful login right after many failures = the attacker probably guessed the password.
        if (login && c.loginSuccess && c.failedLogins10m >= 3) {
            findings.add(new Finding("LOGIN_AFTER_FAILURES", 25,
                    "Successful login immediately after " + c.failedLogins10m + " failed attempts"));
        }

        // ---------- Rule group B: time of access ----------

        // B1. Activity far away from the user's usual hour (more than 3 hours, or 2 standard deviations).
        double threshold = Math.max(3.0, 2 * p.stdLoginHour);
        double deviation = FeatureVector.hourDeviation(c, p);
        if (p.isMature() && deviation > threshold) {
            findings.add(new Finding("UNUSUAL_TIME", login ? 20 : 10, String.format(
                    "Activity at %02d:%02d, %.1f hours away from the user's usual login time (~%02d:%02d)",
                    c.timestamp.getHour(), c.timestamp.getMinute(), deviation,
                    (int) p.meanLoginHour, (int) ((p.meanLoginHour % 1) * 60))));
        }

        // B2. Night-time access (22:00 - 06:00) is risky on its own.
        if (FeatureVector.isOffHours(c.timestamp)) {
            findings.add(new Finding("OFF_HOURS_ACCESS", 10,
                    "Access during off-hours (22:00-06:00)"));
        }

        // ---------- Rule group C: where the user comes from ----------

        boolean failedLogin = login && !c.loginSuccess;
        // (A failed login from a new IP is normal for a typo, so these two rules skip failed logins.)
        if (!failedLogin && p.isNewDevice(c.device)) {
            findings.add(new Finding("NEW_DEVICE", 15,
                    "Device never seen before for this user: " + c.device));
        }
        if (!failedLogin && p.isNewIp(c.ip)) {
            findings.add(new Finding("NEW_IP", 15,
                    "IP address never seen before for this user: " + c.ip));
        }

        // ---------- Rule group D: file behaviour ----------

        if (!login) {
            // D1. Mass download (data exfiltration): 10+ downloads in 10 minutes = 25 pts, 25+ = 40 pts.
            if (c.downloads10m >= 25) {
                findings.add(new Finding("MASS_DOWNLOAD", 40,
                        c.downloads10m + " files downloaded within 10 minutes"));
            } else if (c.downloads10m >= 10) {
                findings.add(new Finding("MASS_DOWNLOAD", 25,
                        c.downloads10m + " files downloaded within 10 minutes"));
            }

            // D2. Much more than this user's own normal daily download volume.
            if (p.isMature() && c.downloads10m >= 5 && c.downloads10m > 3 * Math.max(1, p.avgDownloadsPerDay)) {
                findings.add(new Finding("ABOVE_PERSONAL_BASELINE", 10, String.format(
                        "%d downloads in 10 min vs. a normal average of %.1f per day",
                        c.downloads10m, p.avgDownloadsPerDay)));
            }

            // D3. Many sensitive files touched in a short time.
            if (c.sensitive && c.sensitiveOps10m >= 3) {
                findings.add(new Finding("SENSITIVE_FILE_BURST", 20,
                        c.sensitiveOps10m + " sensitive files accessed within 10 minutes"));
            }

            // D4. Sensitive file that belongs to another department.
            if (c.sensitive && c.crossDepartment) {
                findings.add(new Finding("CROSS_DEPARTMENT_SENSITIVE", 15,
                        "Sensitive file '" + c.resourceName + "' belongs to another department"));
            }

            // D5. Large amount of data in a short time.
            if (c.volumeMb10m >= 200) {
                findings.add(new Finding("LARGE_DATA_VOLUME", 20,
                        String.format("%.0f MB of data accessed within 10 minutes", c.volumeMb10m)));
            }

            // D6. Bulk operations that are not downloads (e.g. mass delete / upload).
            if (c.fileOps10m >= 30 && c.downloads10m < 10) {
                findings.add(new Finding("BULK_FILE_OPERATIONS", 15,
                        c.fileOps10m + " file operations within 10 minutes"));
            }

            // D7. File deletions (especially sensitive files) are always security-relevant.
            if (c.activityType == ActivityType.FILE_DELETE) {
                findings.add(c.sensitive
                        ? new Finding("SENSITIVE_FILE_DELETE", 25,
                                "Deleted sensitive file '" + c.resourceName + "'")
                        : new Finding("FILE_DELETION", 10,
                                "Deleted file '" + c.resourceName + "'"));
            }
        }
        return findings;
    }
}
