package com.threatsense.repository;

import com.threatsense.model.ActivityLog;
import org.springframework.data.jpa.repository.JpaRepository;
import java.time.LocalDateTime;
import java.util.List;

public interface ActivityLogRepository extends JpaRepository<ActivityLog, Long> {

    /** Activities of one employee in a time window (used for the "last 10 minutes" counters). */
    List<ActivityLog> findByEmployeeIdAndTimestampBetween(Long employeeId, LocalDateTime from, LocalDateTime to);

    /** Trusted (low-risk) history used to compute the employee's normal download volume. */
    List<ActivityLog> findByEmployeeIdAndRiskScoreLessThanAndTimestampBetween(
            Long employeeId, int maxRisk, LocalDateTime from, LocalDateTime to);

    /** Training data for the Isolation Forest. */
    List<ActivityLog> findByFeaturesIsNotNullAndRiskScoreLessThan(int maxRisk);

    List<ActivityLog> findTop50ByOrderByTimestampDesc();

    List<ActivityLog> findTop20ByEmployeeIdOrderByTimestampDesc(Long employeeId);

    List<ActivityLog> findByTimestampAfter(LocalDateTime from);
}
