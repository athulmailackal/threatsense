package com.threatsense.detection;

import com.threatsense.model.Severity;
import java.util.List;

/**
 * Final verdict for one event.
 *
 * @param ruleScore total rule points (0-100)
 * @param mlScore   raw Isolation Forest score (0..1, or 0 if the model is not trained yet)
 * @param mlPoints  points the ML score contributed
 * @param totalScore combined risk score 0-100
 * @param severity  LOW / MEDIUM / HIGH / CRITICAL
 * @param findings  every rule / ML finding (the explanation)
 */
public record RiskAssessment(int ruleScore, double mlScore, int mlPoints, int totalScore,
                             Severity severity, List<Finding> findings) { }
