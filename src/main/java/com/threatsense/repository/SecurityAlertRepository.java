package com.threatsense.repository;

import com.threatsense.model.IncidentStatus;
import com.threatsense.model.SecurityAlert;
import com.threatsense.model.Severity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.time.LocalDateTime;
import java.util.List;

public interface SecurityAlertRepository extends JpaRepository<SecurityAlert, Long> {
    List<SecurityAlert> findAllByOrderByCreatedAtDesc();
    List<SecurityAlert> findByStatusOrderByCreatedAtDesc(IncidentStatus status);
    List<SecurityAlert> findBySeverityOrderByCreatedAtDesc(Severity severity);
    List<SecurityAlert> findByStatusAndSeverityOrderByCreatedAtDesc(IncidentStatus status, Severity severity);
    List<SecurityAlert> findByCreatedAtAfter(LocalDateTime from);
    List<SecurityAlert> findByEmployeeIdOrderByCreatedAtDesc(Long employeeId);
    long countByAcknowledgedFalse();
    long countByStatus(IncidentStatus status);
}
