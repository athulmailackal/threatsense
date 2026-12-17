package com.threatsense.detection;

import com.threatsense.model.ActivityLog;
import com.threatsense.model.LoginRecord;
import com.threatsense.repository.ActivityLogRepository;
import com.threatsense.repository.LoginRecordRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import smile.anomaly.IsolationForest;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * MACHINE LEARNING ANOMALY DETECTION (step 3 of the pipeline).
 *
 * Uses the Isolation Forest algorithm from the Smile library.
 *
 * Idea of Isolation Forest: anomalies are "few and different", so they can be separated from the
 * rest of the data with very few random splits. The forest returns a score between 0 and 1:
 * close to 1 = easy to isolate = unusual, around 0.5 or below = normal.
 *
 * Training data: the stored feature vectors (see FeatureVector) of all trusted events.
 * The model is trained at start-up (after demo data is seeded), every 6 hours, and on demand
 * from the admin dashboard.
 */
@Service
public class AnomalyDetectionService {
    private static final Logger log = LoggerFactory.getLogger(AnomalyDetectionService.class);
    /** We need at least this many training events, otherwise the model is meaningless. */
    private static final int MIN_SAMPLES = 50;
    /** Score distance above the baseline at which the ML contribution reaches its maximum. */
    private static final double SPAN = 0.12;

    private final LoginRecordRepository loginRepo;
    private final ActivityLogRepository activityRepo;

    @Value("${threatsense.risk.ml-max-points:30}")
    private int mlMaxPoints;

    // volatile: the model is replaced atomically by the training thread while requests keep scoring
    private volatile IsolationForest forest;
    /** Anomaly score that 97% of the normal training data stays below. Above this = suspicious. */
    private volatile double baseline = 0.6;
    private volatile double[] means;
    private volatile double[] stds;
    private volatile int trainedOn;
    private volatile LocalDateTime trainedAt;

    public AnomalyDetectionService(LoginRecordRepository loginRepo, ActivityLogRepository activityRepo) {
        this.loginRepo = loginRepo;
        this.activityRepo = activityRepo;
    }

    /** Train (or re-train) the Isolation Forest. Returns true if a model was produced. */
    public synchronized boolean train() {
        // 1. Collect feature vectors of all trusted events (low risk) from the database.
        List<double[]> rows = new ArrayList<>();
        for (LoginRecord l : loginRepo.findByFeaturesIsNotNullAndRiskScoreLessThan(BehaviourProfileService.TRUSTED_RISK)) {
            addRow(rows, l.features);
        }
        for (ActivityLog a : activityRepo.findByFeaturesIsNotNullAndRiskScoreLessThan(BehaviourProfileService.TRUSTED_RISK)) {
            addRow(rows, a.features);
        }
        if (rows.size() < MIN_SAMPLES) {
            log.warn("Not enough data to train the Isolation Forest ({} < {})", rows.size(), MIN_SAMPLES);
            return false;
        }
        double[][] data = rows.toArray(new double[0][]);

        // 2. Fit the Smile Isolation Forest (unsupervised - no labels needed).
        IsolationForest model = IsolationForest.fit(data);

        // 3. Calibrate: score the training data itself and use the 97th percentile as the "normal" ceiling.
        double[] scores = model.score(data);
        double[] sorted = scores.clone();
        Arrays.sort(sorted);
        double base = sorted[(int) Math.floor(0.97 * (sorted.length - 1))];

        // 4. Remember mean / std of each feature to explain WHY a new event looks unusual.
        int dim = FeatureVector.NAMES.length;
        double[] mean = new double[dim];
        double[] std = new double[dim];
        for (double[] r : data) for (int j = 0; j < dim; j++) mean[j] += r[j] / data.length;
        for (double[] r : data) for (int j = 0; j < dim; j++) std[j] += Math.pow(r[j] - mean[j], 2) / data.length;
        for (int j = 0; j < dim; j++) std[j] = Math.sqrt(std[j]);

        this.means = mean;
        this.stds = std;
        this.baseline = base;
        this.trainedOn = data.length;
        this.trainedAt = LocalDateTime.now();
        this.forest = model; // publish the model last
        log.info("Isolation Forest trained on {} events (baseline score {})", data.length, String.format("%.3f", base));
        return true;
    }

    /** Periodic re-training so the model keeps up with changing behaviour. */
    @Scheduled(fixedRateString = "${threatsense.model.retrain-interval-ms:21600000}",
               initialDelayString = "${threatsense.model.retrain-interval-ms:21600000}")
    public void scheduledRetrain() {
        train();
    }

    public boolean isReady() { return forest != null; }

    /** Raw anomaly score in (0,1). Returns 0 when the model is not trained yet. */
    public double score(double[] features) {
        IsolationForest f = forest;
        return f == null ? 0 : f.score(features);
    }

    /** Converts the raw score into 0..mlMaxPoints risk points (0 while the score is within the normal range). */
    public int points(double score) {
        if (!isReady()) return 0;
        double x = (score - baseline) / SPAN;
        x = Math.max(0, Math.min(1, x));
        return (int) Math.round(x * mlMaxPoints);
    }

    /** Builds the explanation for the ML part of an alert, e.g. "newIp = 1 (typical 0.02)". */
    public Finding explain(double score, int points, double[] features) {
        if (points <= 0) return null;
        List<String> parts = new ArrayList<>();
        for (int j = 0; j < features.length; j++) {
            double z = (features[j] - means[j]) / Math.max(stds[j], 1e-6);
            if (z > 2.5) {
                parts.add(String.format("%s=%s (typical %.1f)", FeatureVector.NAMES[j],
                        trimNumber(features[j]), means[j]));
            }
        }
        String why = parts.isEmpty() ? "unusual combination of features" : String.join(", ", parts);
        return new Finding("ML_ANOMALY", points, String.format(
                "Isolation Forest anomaly score %.2f (normal below %.2f): %s", score, baseline, why));
    }

    /** Information for the admin dashboard. */
    public Map<String, Object> info() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("algorithm", "Isolation Forest (Smile)");
        m.put("trained", isReady());
        m.put("trainedOnEvents", trainedOn);
        m.put("trainedAt", trainedAt);
        m.put("baselineScore", Math.round(baseline * 1000) / 1000.0);
        m.put("features", FeatureVector.NAMES);
        return m;
    }

    private static void addRow(List<double[]> rows, String csv) {
        double[] v = FeatureVector.parse(csv);
        if (v != null) rows.add(v);
    }

    private static String trimNumber(double d) {
        return d == Math.floor(d) ? String.valueOf((long) d) : String.format("%.1f", d);
    }
}
