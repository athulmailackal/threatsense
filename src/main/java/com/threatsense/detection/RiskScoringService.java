package com.threatsense.detection;

import com.threatsense.model.Severity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * RISK SCORING ALGORITHM (step 4 of the pipeline).
 *
 *   totalScore = min(100, ruleScore + mlPoints)
 *
 *   ruleScore  = sum of the weights of all matching rules (capped at 100)
 *   mlPoints   = 0..30 points from the Isolation Forest anomaly score
 *
 *   Severity bands (configurable in application.properties):
 *       0  - 29  LOW
 *       30 - 59  MEDIUM
 *       60 - 79  HIGH
 *       80 - 100 CRITICAL
 */
@Service
public class RiskScoringService {
    @Value("${threatsense.risk.medium:30}")   private int medium;
    @Value("${threatsense.risk.high:60}")     private int high;
    @Value("${threatsense.risk.critical:80}") private int critical;
    @Value("${threatsense.risk.alert-threshold:10}") private int alertThreshold;

    /** Combine rule findings and the ML result into one RiskAssessment. */
    public RiskAssessment assess(List<Finding> ruleFindings, double mlScore, int mlPoints, Finding mlFinding) {
        int ruleScore = Math.min(100, ruleFindings.stream().mapToInt(Finding::points).sum());
        int total = Math.min(100, ruleScore + mlPoints);

        // Keep the explanation list complete: rule findings first, then the ML finding (if any).
        List<Finding> all = new java.util.ArrayList<>(ruleFindings);
        if (mlFinding != null) all.add(mlFinding);

        return new RiskAssessment(ruleScore, mlScore, mlPoints, total, severityOf(total), all);
    }

    public Severity severityOf(int score) {
        if (score >= critical) return Severity.CRITICAL;
        if (score >= high) return Severity.HIGH;
        if (score >= medium) return Severity.MEDIUM;
        return Severity.LOW;
    }

    /** Scores below this value are not worth an alert (the event is just stored). */
    public int alertThreshold() { return alertThreshold; }
}
