package com.threatsense.config;

import com.threatsense.model.Employee;
import com.threatsense.repository.EmployeeRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.io.IOException;
import java.time.LocalDateTime;

/**
 * SESSION SECURITY. Runs before every /api/portal/** and /api/admin/** call.
 *
 * It rejects the request when:
 *   - there is no login session                         -> 401
 *   - the account was locked by the automated response  -> 401
 *   - the session is older than the last "force logout" -> 401  (HIGH-risk response)
 *   - a non-admin calls /api/admin/**                   -> 403
 * Otherwise the current Employee is stored in the request ("employee" attribute) for controllers.
 */
@Component
public class AuthInterceptor implements HandlerInterceptor {
    public static final String SESSION_USER = "uid";
    public static final String SESSION_LOGIN_AT = "loginAt";

    private final EmployeeRepository employeeRepo;

    public AuthInterceptor(EmployeeRepository employeeRepo) {
        this.employeeRepo = employeeRepo;
    }

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws IOException {
        HttpSession session = req.getSession(false);
        Long uid = session == null ? null : (Long) session.getAttribute(SESSION_USER);
        LocalDateTime loginAt = session == null ? null : (LocalDateTime) session.getAttribute(SESSION_LOGIN_AT);
        Employee emp = uid == null ? null : employeeRepo.findById(uid).orElse(null);

        if (emp == null) return reject(res, 401, "Not logged in");

        if (emp.isBanned()) {
            session.invalidate();
            return reject(res, 401, "Account has been banned by an administrator");
        }
        if (emp.isLocked()) {
            session.invalidate();
            return reject(res, 401, "Account temporarily restricted by the security system");
        }
        if (emp.forceLogoutAt != null && loginAt != null && !loginAt.isAfter(emp.forceLogoutAt)) {
            session.invalidate();
            return reject(res, 401, "Session terminated by the security system due to suspicious activity");
        }
        if (req.getRequestURI().startsWith("/api/admin") && !emp.isAdmin()) {
            return reject(res, 403, "Administrator access required");
        }
        req.setAttribute("employee", emp);
        return true;
    }

    private boolean reject(HttpServletResponse res, int status, String message) throws IOException {
        res.setStatus(status);
        res.setContentType("application/json");
        res.getWriter().write("{\"error\":\"" + message + "\"}");
        return false;
    }
}
