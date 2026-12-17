package com.threatsense.service;

import com.threatsense.detection.RiskAssessment;
import com.threatsense.model.ResponseAction;
import com.threatsense.model.SecurityAlert;

/**
 * Result of analysing one event.
 *
 * @param assessment risk score + explanation
 * @param alert      the alert created (null if the risk was too low / suppressed)
 * @param action     automated response that was applied (null if none)
 */
public record Outcome(RiskAssessment assessment, SecurityAlert alert, ResponseAction action) {

    /** True when the automated response must stop the user (force logout, lock, or autoban). */
    public boolean blocked() {
        return action == ResponseAction.SESSION_TERMINATED
                || action == ResponseAction.ACCOUNT_LOCKED
                || action == ResponseAction.ACCOUNT_BANNED;
    }

    public int score() { return assessment == null ? 0 : assessment.totalScore(); }
}
