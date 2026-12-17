package com.threatsense.detection;

import com.threatsense.model.ActivityType;
import com.threatsense.model.Employee;
import com.threatsense.model.Severity;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Unit tests for the rule engine and the risk scoring bands (no database or Spring context needed). */
class RuleEngineTest {
    private final RuleEngine rules = new RuleEngine();

    /** A mature profile: logs in ~09:30 from one known IP and device. */
    private UserProfile profile() {
        UserProfile p = new UserProfile();
        p.knownIps.add("10.0.0.5");
        p.knownDevices.add("Chrome on Windows");
        p.meanLoginHour = 9.5;
        p.stdLoginHour = 0.7;
        p.trustedLogins = 20;
        p.avgDownloadsPerDay = 1;
        return p;
    }

    private EventContext login(int hour, String ip, String device, boolean ok, int failed) {
        EventContext c = new EventContext();
        c.kind = EventKind.LOGIN;
        c.employee = new Employee();
        c.timestamp = LocalDateTime.now().withHour(hour).withMinute(0);
        c.ip = ip;
        c.device = device;
        c.loginSuccess = ok;
        c.failedLogins10m = failed;
        return c;
    }

    private RiskScoringService scoring() {
        RiskScoringService s = new RiskScoringService();
        ReflectionTestUtils.setField(s, "medium", 30);
        ReflectionTestUtils.setField(s, "high", 60);
        ReflectionTestUtils.setField(s, "critical", 80);
        ReflectionTestUtils.setField(s, "alertThreshold", 10);
        return s;
    }

    @Test
    void normalLoginHasNoFindings() {
        assertTrue(rules.evaluate(login(9, "10.0.0.5", "Chrome on Windows", true, 0), profile()).isEmpty());
    }

    @Test
    void newDeviceAndIpAtNightIsFlagged() {
        List<Finding> f = rules.evaluate(login(3, "203.0.113.45", "Firefox on Kali", true, 0), profile());
        assertTrue(f.stream().anyMatch(x -> x.rule().equals("NEW_DEVICE")));
        assertTrue(f.stream().anyMatch(x -> x.rule().equals("NEW_IP")));
        assertTrue(f.stream().anyMatch(x -> x.rule().equals("UNUSUAL_TIME")));
        assertTrue(f.stream().anyMatch(x -> x.rule().equals("OFF_HOURS_ACCESS")));
    }

    @Test
    void compromisedAccountIsCritical() {
        // 6 failures, then a successful login at 3 AM from a new IP and device
        List<Finding> f = rules.evaluate(login(3, "203.0.113.45", "Firefox on Kali", true, 6), profile());
        RiskAssessment a = scoring().assess(f, 0, 0, null);
        assertEquals(Severity.CRITICAL, a.severity());
        assertEquals(100, a.totalScore()); // capped at 100
    }

    @Test
    void severityBands() {
        RiskScoringService s = scoring();
        assertEquals(Severity.LOW, s.severityOf(29));
        assertEquals(Severity.MEDIUM, s.severityOf(30));
        assertEquals(Severity.HIGH, s.severityOf(60));
        assertEquals(Severity.CRITICAL, s.severityOf(80));
    }

    @Test
    void newEmployeeWithoutHistoryIsNotFlaggedAsNew() {
        UserProfile empty = new UserProfile(); // cold start
        assertFalse(empty.isNewIp("1.2.3.4"));
        assertFalse(empty.isNewDevice("X"));
    }

    @Test
    void featureVectorRoundTrip() {
        double[] v = {1.5, 0, 1, 1, 3, 10, 2, 120.25};
        assertArrayEquals(v, FeatureVector.parse(FeatureVector.serialize(v)), 1e-9);
        assertNull(FeatureVector.parse("1,2,3"));
    }

    @Test
    void fileDeletionsAreFlagged() {
        EventContext normalDel = new EventContext();
        normalDel.kind = EventKind.ACTIVITY;
        normalDel.employee = new Employee();
        normalDel.timestamp = LocalDateTime.now().withHour(9).withMinute(0);
        normalDel.ip = "10.0.0.5";
        normalDel.device = "Chrome on Windows";
        normalDel.activityType = ActivityType.FILE_DELETE;
        normalDel.resourceName = "notes.txt";
        normalDel.sensitive = false;

        List<Finding> f1 = rules.evaluate(normalDel, profile());
        assertTrue(f1.stream().anyMatch(x -> x.rule().equals("FILE_DELETION")));

        normalDel.sensitive = true;
        List<Finding> f2 = rules.evaluate(normalDel, profile());
        assertTrue(f2.stream().anyMatch(x -> x.rule().equals("SENSITIVE_FILE_DELETE")));
    }
}
