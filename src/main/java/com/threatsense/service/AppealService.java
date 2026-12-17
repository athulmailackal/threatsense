package com.threatsense.service;

import com.threatsense.model.AppealStatus;
import com.threatsense.model.BanAppeal;
import com.threatsense.model.Employee;
import com.threatsense.repository.BanAppealRepository;
import com.threatsense.repository.EmployeeRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * Manages ban appeals submitted by banned users and reviewed by administrators.
 */
@Service
public class AppealService {

    public record SubmitResult(boolean success, int httpStatus, String message, BanAppeal appeal) { }

    private final BanAppealRepository appealRepo;
    private final EmployeeRepository employeeRepo;
    private final PasswordEncoder encoder;
    private final ResponseService responseService;

    public AppealService(BanAppealRepository appealRepo, EmployeeRepository employeeRepo,
                         PasswordEncoder encoder, ResponseService responseService) {
        this.appealRepo = appealRepo;
        this.employeeRepo = employeeRepo;
        this.encoder = encoder;
        this.responseService = responseService;
    }

    /** Authenticate the banned user by username + password and record an appeal. */
    public SubmitResult submit(String username, String password, String message) {
        Employee emp = username == null ? null : employeeRepo.findByUsername(username.trim()).orElse(null);
        if (emp == null || password == null || !encoder.matches(password, emp.passwordHash)) {
            return new SubmitResult(false, 401, "Invalid username or password.", null);
        }
        if (!emp.isBanned()) {
            return new SubmitResult(false, 400, "Only banned accounts can submit an appeal.", null);
        }
        String trimmed = message == null ? "" : message.trim();
        if (trimmed.isEmpty()) {
            return new SubmitResult(false, 400, "Please enter an explanation for your appeal.", null);
        }
        if (appealRepo.existsByEmployeeIdAndStatus(emp.id, AppealStatus.PENDING)) {
            return new SubmitResult(false, 400, "You already have a pending appeal under review.", null);
        }

        BanAppeal appeal = new BanAppeal();
        appeal.employeeId = emp.id;
        appeal.username = emp.username;
        appeal.fullName = emp.fullName;
        appeal.department = emp.department;
        appeal.banReason = emp.banReason;
        appeal.message = trimmed.length() > 2000 ? trimmed.substring(0, 2000) : trimmed;
        appeal.status = AppealStatus.PENDING;
        appeal.createdAt = LocalDateTime.now();
        return new SubmitResult(true, 200, "Appeal submitted. An administrator will review your request.", appealRepo.save(appeal));
    }

    public List<BanAppeal> list(AppealStatus status) {
        return status == null
                ? appealRepo.findAllByOrderByCreatedAtDesc()
                : appealRepo.findByStatusOrderByCreatedAtDesc(status);
    }

    public long pendingCount() {
        return appealRepo.countByStatus(AppealStatus.PENDING);
    }

    public Optional<BanAppeal> latestForEmployee(Long employeeId) {
        return employeeId == null ? Optional.empty() : appealRepo.findTopByEmployeeIdOrderByCreatedAtDesc(employeeId);
    }

    /** Approve a pending appeal and unban the user account. */
    public BanAppeal approve(Long id, String notes, Employee admin) {
        BanAppeal appeal = getPending(id);
        appeal.status = AppealStatus.APPROVED;
        appeal.adminNotes = trimNotes(notes);
        appeal.reviewedAt = LocalDateTime.now();
        appeal.reviewedBy = admin.username;
        BanAppeal saved = appealRepo.save(appeal);

        employeeRepo.findById(appeal.employeeId).ifPresent(responseService::unban);
        return saved;
    }

    /** Reject a pending appeal (the account remains banned). */
    public BanAppeal reject(Long id, String notes, Employee admin) {
        BanAppeal appeal = getPending(id);
        appeal.status = AppealStatus.REJECTED;
        appeal.adminNotes = trimNotes(notes);
        appeal.reviewedAt = LocalDateTime.now();
        appeal.reviewedBy = admin.username;
        return appealRepo.save(appeal);
    }

    private BanAppeal getPending(Long id) {
        BanAppeal appeal = appealRepo.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Appeal not found"));
        if (appeal.status != AppealStatus.PENDING) {
            throw new IllegalArgumentException("Appeal has already been reviewed");
        }
        return appeal;
    }

    private static String trimNotes(String notes) {
        if (notes == null || notes.isBlank()) return null;
        String t = notes.trim();
        return t.length() > 1000 ? t.substring(0, 1000) : t;
    }
}
