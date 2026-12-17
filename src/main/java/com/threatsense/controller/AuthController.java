package com.threatsense.controller;

import com.threatsense.config.AuthInterceptor;
import com.threatsense.model.Employee;
import com.threatsense.service.AppealService;
import com.threatsense.service.AuthService;
import com.threatsense.service.AuthService.LoginResult;
import com.threatsense.service.ClientInfo;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/** Login / logout / "who am I" endpoints used by the login page. */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    /** demoIp / demoDevice are optional and only honoured when threatsense.demo-mode=true. */
    public record LoginRequest(String username, String password, String demoIp, String demoDevice) { }
    public record AppealRequest(String username, String password, String message) { }

    private final AuthService authService;
    private final AppealService appealService;

    @Value("${threatsense.demo-mode:false}")
    private boolean demoMode;

    public AuthController(AuthService authService, AppealService appealService) {
        this.authService = authService;
        this.appealService = appealService;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest body, HttpServletRequest request) {
        // Where does the request really come from? (IP address + browser/OS)
        String ip = ClientInfo.ip(request);
        String device = ClientInfo.device(request);

        // Demo mode: let the tester pretend to use another IP / device (to show the detection live).
        if (demoMode) {
            if (isSafe(body.demoIp())) ip = body.demoIp().trim();
            if (isSafe(body.demoDevice())) device = body.demoDevice().trim();
        }

        // Check the password AND run the behaviour analysis (see AuthService / ThreatAnalysisService).
        LoginResult result = authService.login(body.username(), body.password(), ip, device);
        if (!result.success()) {
            if (result.banned()) {
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("error", result.message());
                err.put("banned", true);
                if (result.employee() != null) {
                    err.put("username", result.employee().username);
                    err.put("banReason", result.employee().banReason);
                    appealService.latestForEmployee(result.employee().id).ifPresent(a -> {
                        err.put("appealStatus", a.status.name());
                        if (a.adminNotes != null) err.put("appealAdminNotes", a.adminNotes);
                    });
                }
                return ResponseEntity.status(401).body(err);
            }
            return ResponseEntity.status(401).body(Map.of("error", result.message()));
        }

        // Start a fresh session (the old one is discarded to prevent session fixation).
        HttpSession old = request.getSession(false);
        if (old != null) old.invalidate();
        HttpSession session = request.getSession(true);
        session.setAttribute(AuthInterceptor.SESSION_USER, result.employee().id);
        session.setAttribute(AuthInterceptor.SESSION_LOGIN_AT, LocalDateTime.now());
        return ResponseEntity.ok(profile(result.employee()));
    }

    @PostMapping("/appeal")
    public ResponseEntity<?> appeal(@RequestBody AppealRequest body) {
        AppealService.SubmitResult r = appealService.submit(body.username(), body.password(), body.message());
        if (!r.success()) {
            return ResponseEntity.status(r.httpStatus()).body(Map.of("error", r.message()));
        }
        return ResponseEntity.ok(Map.of(
                "status", "submitted",
                "message", r.message(),
                "appealId", r.appeal().id));
    }

    @PostMapping("/logout")
    public Map<String, String> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) session.invalidate();
        return Map.of("status", "logged out");
    }

    /** Protected by AuthInterceptor, so it returns 401 when the session is missing or terminated. */
    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        return profile((Employee) request.getAttribute("employee"));
    }

    private Map<String, Object> profile(Employee e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.id);
        m.put("username", e.username);
        m.put("fullName", e.fullName);
        m.put("department", e.department);
        m.put("role", e.role);
        return m;
    }

    /** Accept only short, printable values for the demo overrides. */
    private boolean isSafe(String s) {
        return s != null && !s.isBlank() && s.length() <= 60 && s.matches("[\\w .:()/\\-]+");
    }
}
