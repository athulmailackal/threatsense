package com.threatsense.detection;

import java.time.LocalDateTime;

/**
 * Converts an event into the numeric feature vector used by the Isolation Forest.
 *
 * All features are DEVIATIONS from the employee's own normal behaviour (e.g. hours away from
 * their usual login hour, "is this IP new for this user"), so ONE global model can still
 * detect user-specific anomalies.
 *
 * Index : meaning
 *   0 hourDeviation : hours between this event and the user's usual login hour (0-12)
 *   1 offHours      : 1 if the event happens between 22:00 and 06:00
 *   2 newIp         : 1 if the IP was never seen for this user
 *   3 newDevice     : 1 if the device was never seen for this user
 *   4 failedLogins  : failed logins in the last 10 minutes
 *   5 fileOps       : file operations in the last 10 minutes
 *   6 sensitiveOps  : sensitive-file operations in the last 10 minutes
 *   7 volumeMb      : data volume touched in the last 10 minutes (MB)
 */
public final class FeatureVector {
    public static final String[] NAMES = {
            "hourDeviation", "offHours", "newIp", "newDevice",
            "failedLogins10m", "fileOps10m", "sensitiveOps10m", "volumeMb10m"
    };

    private FeatureVector() { }

    public static boolean isOffHours(LocalDateTime t) {
        return t.getHour() >= 22 || t.getHour() < 6;
    }

    /** Hour of day as a decimal number, e.g. 14:30 -> 14.5 */
    public static double hourOf(LocalDateTime t) {
        return t.getHour() + t.getMinute() / 60.0;
    }

    /** Hours between the event time and the user's usual login hour. */
    public static double hourDeviation(EventContext c, UserProfile p) {
        if (p.trustedLogins == 0) return 0;
        return UserProfile.circularDiff(hourOf(c.timestamp), p.meanLoginHour);
    }

    public static double[] build(EventContext c, UserProfile p) {
        return new double[]{
                hourDeviation(c, p),
                isOffHours(c.timestamp) ? 1 : 0,
                p.isNewIp(c.ip) ? 1 : 0,
                p.isNewDevice(c.device) ? 1 : 0,
                c.failedLogins10m,
                c.fileOps10m,
                c.sensitiveOps10m,
                c.volumeMb10m
        };
    }

    /** Store a vector in a database column as CSV ("1.5,0.0,0.0,..."). */
    public static String serialize(double[] v) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < v.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(Math.round(v[i] * 1000) / 1000.0);
        }
        return sb.toString();
    }

    /** Inverse of serialize(); returns null if the text is malformed. */
    public static double[] parse(String csv) {
        if (csv == null) return null;
        String[] parts = csv.split(",");
        if (parts.length != NAMES.length) return null;
        try {
            double[] v = new double[parts.length];
            for (int i = 0; i < parts.length; i++) v[i] = Double.parseDouble(parts[i].trim());
            return v;
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
