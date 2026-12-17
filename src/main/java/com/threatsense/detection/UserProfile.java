package com.threatsense.detection;

import java.util.HashSet;
import java.util.Set;

/**
 * The learned "normal behaviour" of one employee (User Behaviour Analytics).
 * Built from the last 30 days of trusted (low-risk) activity by BehaviourProfileService.
 */
public class UserProfile {
    /** Minimum number of trusted logins before we trust the profile enough to flag "new" IPs/devices. */
    public static final int MIN_HISTORY = 5;

    public Set<String> knownIps = new HashSet<>();
    public Set<String> knownDevices = new HashSet<>();

    /** Typical login hour (0-24, circular mean) and its spread in hours. */
    public double meanLoginHour = 10;
    public double stdLoginHour = 2;

    public int trustedLogins;
    public int trustedActivities;
    public double avgDownloadsPerDay;

    /** Cold-start protection: a brand new employee has no history, so we must not call everything "new". */
    public boolean isMature() { return trustedLogins >= MIN_HISTORY; }

    public boolean isNewIp(String ip) { return isMature() && !knownIps.contains(ip); }

    public boolean isNewDevice(String device) { return isMature() && !knownDevices.contains(device); }

    /** Shortest distance between two clock hours, e.g. 23h and 1h are 2 hours apart. */
    public static double circularDiff(double a, double b) {
        double d = Math.abs(a - b) % 24;
        return Math.min(d, 24 - d);
    }
}
