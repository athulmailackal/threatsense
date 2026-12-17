package com.threatsense.repository;

import com.threatsense.model.AppealStatus;
import com.threatsense.model.BanAppeal;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface BanAppealRepository extends JpaRepository<BanAppeal, Long> {
    List<BanAppeal> findAllByOrderByCreatedAtDesc();
    List<BanAppeal> findByStatusOrderByCreatedAtDesc(AppealStatus status);
    Optional<BanAppeal> findTopByEmployeeIdOrderByCreatedAtDesc(Long employeeId);
    boolean existsByEmployeeIdAndStatus(Long employeeId, AppealStatus status);
    long countByStatus(AppealStatus status);
}
