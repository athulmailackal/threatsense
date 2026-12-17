package com.threatsense.repository;

import com.threatsense.model.LoginRecord;
import org.springframework.data.jpa.repository.JpaRepository;
import java.time.LocalDateTime;
import java.util.List;

public interface LoginRecordRepository extends JpaRepository<LoginRecord, Long> {

    /** Successful, low-risk logins in a time window = the "trusted history" used to learn normal behaviour. */
    List<LoginRecord> findByEmployeeIdAndSuccessTrueAndRiskScoreLessThanAndTimestampBetween(
            Long employeeId, int maxRisk, LocalDateTime from, LocalDateTime to);

    /** Number of failed logins in a window (used by the "repeated failed login" rule). */
    long countByEmployeeIdAndSuccessFalseAndTimestampBetween(Long employeeId, LocalDateTime from, LocalDateTime to);

    /** Training data for the Isolation Forest. */
    List<LoginRecord> findByFeaturesIsNotNullAndRiskScoreLessThan(int maxRisk);

    List<LoginRecord> findTop50ByOrderByTimestampDesc();

    List<LoginRecord> findByTimestampAfter(LocalDateTime from);
}
