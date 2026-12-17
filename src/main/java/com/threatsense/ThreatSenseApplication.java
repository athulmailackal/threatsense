package com.threatsense;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * ENTRY POINT of ThreatSense.
 *
 * High level flow of the whole system (read this first):
 *
 *   Browser (HTML/JS)
 *      |  REST calls
 *      v
 *   Controllers  (AuthController, PortalController, AdminController, ...)
 *      |
 *      v
 *   AuthService / PortalService  --> every login & file action becomes an "event"
 *      |
 *      v
 *   ThreatAnalysisService  (the heart of the project)
 *      1. BehaviourProfileService : learn what is "normal" for this employee
 *      2. RuleEngine              : rule based anomaly detection
 *      3. AnomalyDetectionService : Isolation Forest (Smile ML library)
 *      4. RiskScoringService      : combine everything into a 0-100 score + severity
 *      5. IncidentService         : create a security alert / incident
 *      6. ResponseService         : automated response (notify, force logout, lock account)
 *      |
 *      v
 *   Repositories (Spring Data JPA) --> MySQL
 */
@SpringBootApplication
@EnableScheduling // needed for the periodic ML model retraining in AnomalyDetectionService
public class ThreatSenseApplication {
    public static void main(String[] args) {
        SpringApplication.run(ThreatSenseApplication.class, args);
    }
}
