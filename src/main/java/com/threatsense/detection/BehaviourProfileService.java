package com.threatsense.detection;

import com.threatsense.model.ActivityLog;
import com.threatsense.model.ActivityType;
import com.threatsense.model.LoginRecord;
import com.threatsense.repository.ActivityLogRepository;
import com.threatsense.repository.LoginRecordRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * USER BEHAVIOUR ANALYTICS (step 1 of the pipeline).
 *
 * Learns what is "normal" for an employee by looking at their last 30 days of history:
 * which IPs and devices they use, at what time of day they usually log in, and how many
 * files they usually download. Only TRUSTED events (risk score below 30) are used, so an
 * attacker cannot "teach" the system that malicious behaviour is normal.
 */
@Service
public class BehaviourProfileService {
    /** Events with a risk score below this value are considered trusted history. */
    public static final int TRUSTED_RISK = 30;
    private static final int HISTORY_DAYS = 30;

    private final LoginRecordRepository loginRepo;
    private final ActivityLogRepository activityRepo;

    public BehaviourProfileService(LoginRecordRepository loginRepo, ActivityLogRepository activityRepo) {
        this.loginRepo = loginRepo;
        this.activityRepo = activityRepo;
    }

    /** Build the profile of an employee using only history BEFORE the moment "asOf". */
    public UserProfile build(Long employeeId, LocalDateTime asOf) {
        LocalDateTime from = asOf.minusDays(HISTORY_DAYS);
        UserProfile profile = new UserProfile();

        // ---- 1. login behaviour: IPs, devices and usual login hour ----
        List<LoginRecord> logins = loginRepo
                .findByEmployeeIdAndSuccessTrueAndRiskScoreLessThanAndTimestampBetween(
                        employeeId, TRUSTED_RISK, from, asOf);

        double sumSin = 0, sumCos = 0;
        for (LoginRecord l : logins) {
            profile.knownIps.add(l.ip);
            profile.knownDevices.add(l.device);
            // Hours are circular (23:00 is close to 01:00), so average them as angles.
            double angle = FeatureVector.hourOf(l.timestamp) / 24.0 * 2 * Math.PI;
            sumSin += Math.sin(angle);
            sumCos += Math.cos(angle);
        }
        profile.trustedLogins = logins.size();

        if (!logins.isEmpty()) {
            double mean = Math.atan2(sumSin, sumCos) / (2 * Math.PI) * 24.0;
            if (mean < 0) mean += 24;
            profile.meanLoginHour = mean;

            // Standard deviation (circular) = how much the login hour normally varies.
            double sq = 0;
            for (LoginRecord l : logins) {
                double d = UserProfile.circularDiff(FeatureVector.hourOf(l.timestamp), mean);
                sq += d * d;
            }
            profile.stdLoginHour = Math.sqrt(sq / logins.size());
        }

        // ---- 2. file behaviour: average downloads on days the user was active ----
        List<ActivityLog> activities = activityRepo
                .findByEmployeeIdAndRiskScoreLessThanAndTimestampBetween(employeeId, TRUSTED_RISK, from, asOf);
        Set<java.time.LocalDate> activeDays = new HashSet<>();
        int downloads = 0;
        for (ActivityLog a : activities) {
            activeDays.add(a.timestamp.toLocalDate());
            if (a.type == ActivityType.FILE_DOWNLOAD) downloads++;
        }
        profile.trustedActivities = activities.size();
        profile.avgDownloadsPerDay = activeDays.isEmpty() ? 0 : (double) downloads / activeDays.size();

        return profile;
    }
}
