package com.threatsense;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.threatsense.model.Employee;
import com.threatsense.model.ResponseAction;
import com.threatsense.model.Severity;
import com.threatsense.repository.BanAppealRepository;
import com.threatsense.repository.EmployeeRepository;
import com.threatsense.service.Outcome;
import com.threatsense.service.ResponseService;
import com.threatsense.service.SimulationService;
import com.threatsense.service.ThreatAnalysisService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.LocalDateTime;
import java.util.Map;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Integration tests for administrator ban / unban functionality. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("h2")
class BanUserTest {

    @Autowired private MockMvc mvc;
    @Autowired private EmployeeRepository employeeRepo;
    @Autowired private BanAppealRepository appealRepo;
    @Autowired private ResponseService responseService;
    @Autowired private SimulationService simulationService;
    @Autowired private ThreatAnalysisService threatAnalysis;
    @Autowired private ObjectMapper json;

    private Employee admin;
    private Employee alice;
    private Employee bob;
    private Employee carol;

    @BeforeEach
    void setUp() {
        admin = employeeRepo.findByUsername("admin").orElseThrow();
        alice = employeeRepo.findByUsername("alice").orElseThrow();
        bob = employeeRepo.findByUsername("bob").orElseThrow();
        carol = employeeRepo.findByUsername("carol").orElseThrow();
        appealRepo.deleteAll();
        responseService.unban(alice);
        responseService.unban(bob);
        responseService.unban(carol);
    }

    private MockHttpSession loginAs(String username, String password) throws Exception {
        MvcResult res = mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\",\"demoIp\":\"10.10.1.21\",\"demoDevice\":\"Edge on Windows\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) res.getRequest().getSession(false);
    }

    @Test
    void adminCanBanAndUnbanUserAndActiveSessionIsTerminated() throws Exception {
        MockHttpSession adminSession = loginAs("admin", "Admin@123");
        MockHttpSession aliceSession = loginAs("alice", "Pass@123");

        // Active session works before ban
        mvc.perform(get("/api/portal/files").session(aliceSession))
                .andExpect(status().isOk());

        // Ban alice with a reason
        mvc.perform(post("/api/admin/users/" + alice.id + "/ban")
                        .session(adminSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"Confirmed insider threat\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("banned"));

        // Users list & summary reflect ban
        mvc.perform(get("/api/admin/users").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.username=='alice')].banned", contains(true)))
                .andExpect(jsonPath("$[?(@.username=='alice')].banReason", contains("Confirmed insider threat")));

        mvc.perform(get("/api/admin/summary").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bannedAccounts").value(1));

        // Existing session is immediately rejected
        mvc.perform(get("/api/portal/files").session(aliceSession))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error", containsString("banned")));

        // Subsequent login is rejected with reason
        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error", allOf(
                        containsString("banned"),
                        containsString("Confirmed insider threat"))));

        // Simulation refuses banned target
        Map<String, Object> sim = simulationService.run("NORMAL", employeeRepo.findById(alice.id).orElseThrow());
        assertTrue(String.valueOf(sim.get("error")).contains("banned"));

        // Unban alice -> she can log in again
        mvc.perform(post("/api/admin/users/" + alice.id + "/unban")
                        .session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("unbanned"));

        mvc.perform(get("/api/admin/summary").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bannedAccounts").value(0));

        loginAs("alice", "Pass@123");
    }

    @Test
    void banWorksWithoutBodyAndRejectsAdminOrNonAdminCaller() throws Exception {
        MockHttpSession adminSession = loginAs("admin", "Admin@123");
        MockHttpSession bobSession = loginAs("bob", "Pass@123");

        // Non-admin cannot ban
        mvc.perform(post("/api/admin/users/" + alice.id + "/ban")
                        .session(bobSession))
                .andExpect(status().isForbidden());

        // Admin cannot be banned
        mvc.perform(post("/api/admin/users/" + admin.id + "/ban")
                        .session(adminSession))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("Administrator")));

        // Ban without request body succeeds
        mvc.perform(post("/api/admin/users/" + bob.id + "/ban")
                        .session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("banned"));

        assertTrue(employeeRepo.findById(bob.id).orElseThrow().isBanned());
    }

    @Test
    void riskScore80PlusTriggersAutobanAndDoesNotBanAdmin() throws Exception {
        MockHttpSession adminSession = loginAs("admin", "Admin@123");

        // 60-79 (HIGH) temporarily locks the account and shows up under lockedAccounts / users
        ResponseAction high = responseService.respond(carol, Severity.HIGH, 79);
        assertEquals(ResponseAction.ACCOUNT_LOCKED, high);
        Employee lockedCarol = employeeRepo.findById(carol.id).orElseThrow();
        assertTrue(lockedCarol.isLocked());
        assertFalse(lockedCarol.isBanned());

        mvc.perform(get("/api/admin/summary").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lockedAccounts").value(1));
        mvc.perform(get("/api/admin/users").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.username=='carol')].locked", contains(true)));

        responseService.unlock(lockedCarol);

        // Admins are never auto-banned even at 95
        ResponseAction adminHigh = responseService.respond(admin, Severity.CRITICAL, 95);
        assertEquals(ResponseAction.ADMIN_NOTIFIED, adminHigh);
        assertFalse(employeeRepo.findById(admin.id).orElseThrow().isBanned());

        // 80+ risk score through ThreatAnalysisService triggers autoban (and clears temporary lock)
        LocalDateTime night = LocalDateTime.now().withHour(3).withMinute(0);
        for (int i = 1; i <= 3; i++) {
            threatAnalysis.processLogin(carol, false, "203.0.113.45", "Firefox on Kali Linux", night.plusSeconds(i * 5L));
        }
        Outcome criticalLogin = threatAnalysis.processLogin(
                carol, true, "203.0.113.45", "Firefox on Kali Linux", night.plusSeconds(25));
        assertTrue(criticalLogin.score() >= 80, "Expected risk score >= 80 but was " + criticalLogin.score());
        assertEquals(ResponseAction.ACCOUNT_BANNED, criticalLogin.action());
        assertTrue(criticalLogin.blocked());

        Employee updated = employeeRepo.findById(carol.id).orElseThrow();
        assertTrue(updated.isBanned());
        assertFalse(updated.isLocked());
        assertNotNull(updated.banReason);
        assertTrue(updated.banReason.contains("risk score"));
    }

    @Test
    void bannedUserCanSubmitAppealAndAdminCanRejectOrApprove() throws Exception {
        MockHttpSession adminSession = loginAs("admin", "Admin@123");

        // Non-banned user cannot submit appeal
        mvc.perform(post("/api/auth/appeal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\",\"message\":\"Please unban\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("Only banned")));

        // Auto-ban alice at 85 risk score
        ResponseAction action = responseService.respond(alice, Severity.CRITICAL, 85);
        assertEquals(ResponseAction.ACCOUNT_BANNED, action);

        // Wrong password is rejected
        mvc.perform(post("/api/auth/appeal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"WrongPass\",\"message\":\"Please unban\"}"))
                .andExpect(status().isUnauthorized());

        // Blank message is rejected
        mvc.perform(post("/api/auth/appeal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\",\"message\":\"   \"}"))
                .andExpect(status().isBadRequest());

        // Valid appeal succeeds
        MvcResult submitted = mvc.perform(post("/api/auth/appeal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\",\"message\":\"I was travelling for work.\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("submitted"))
                .andReturn();
        long firstId = json.readTree(submitted.getResponse().getContentAsString()).get("appealId").asLong();

        // Duplicate pending appeal is rejected
        mvc.perform(post("/api/auth/appeal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\",\"message\":\"Second appeal\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("pending appeal")));

        // Login attempt reflects banned + PENDING appeal
        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.banned").value(true))
                .andExpect(jsonPath("$.appealStatus").value("PENDING"));

        // Admin counters reflect pending appeal
        mvc.perform(get("/api/admin/alerts/unread-count").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pendingAppeals").value(1));

        // Admin rejects first appeal -> alice stays banned
        mvc.perform(post("/api/admin/appeals/" + firstId + "/reject")
                        .session(adminSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"notes\":\"Need manager confirmation\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REJECTED"));
        assertTrue(employeeRepo.findById(alice.id).orElseThrow().isBanned());

        // Re-reviewing fails
        mvc.perform(post("/api/admin/appeals/" + firstId + "/approve")
                        .session(adminSession))
                .andExpect(status().isBadRequest());

        // Login shows REJECTED + admin notes
        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.appealStatus").value("REJECTED"))
                .andExpect(jsonPath("$.appealAdminNotes").value("Need manager confirmation"));

        // Alice submits a new appeal and admin approves it -> alice is unbanned and can log in
        MvcResult second = mvc.perform(post("/api/auth/appeal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"Pass@123\",\"message\":\"Manager approved my travel access.\"}"))
                .andExpect(status().isOk())
                .andReturn();
        long secondId = json.readTree(second.getResponse().getContentAsString()).get("appealId").asLong();

        mvc.perform(post("/api/admin/appeals/" + secondId + "/approve")
                        .session(adminSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"notes\":\"Verified with manager\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));

        assertFalse(employeeRepo.findById(alice.id).orElseThrow().isBanned());
        loginAs("alice", "Pass@123");
    }

    @Test
    void blockedLoginsAndConsecutiveFailuresAppearInIncidentLogs() throws Exception {
        MockHttpSession adminSession = loginAs("admin", "Admin@123");

        // Unknown username login attempt creates an incident
        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ghost_user\",\"password\":\"bad\"}"))
                .andExpect(status().isUnauthorized());

        // Banned user login attempt creates a LOGIN_BLOCKED_BANNED incident
        responseService.ban(bob, "Test ban");
        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob\",\"password\":\"Pass@123\"}"))
                .andExpect(status().isUnauthorized());

        // 4 consecutive failed logins for alice produce alerts for both 3rd and 4th attempts
        for (int i = 0; i < 4; i++) {
            mvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"alice\",\"password\":\"WrongPass\"}"))
                    .andExpect(status().isUnauthorized());
        }

        mvc.perform(get("/api/admin/alerts").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.username=='ghost_user')].eventType", hasItem("LOGIN_FAILED")))
                .andExpect(jsonPath("$[?(@.username=='bob')].eventType", hasItem("LOGIN_BLOCKED_BANNED")))
                .andExpect(jsonPath("$[?(@.username=='alice' && @.eventType=='LOGIN_FAILED')]", hasSize(greaterThanOrEqualTo(2))));

        // Compromised account simulation reaches CRITICAL (80+) and shows up under ?severity=CRITICAL
        Map<String, Object> sim = simulationService.run("COMPROMISED_ACCOUNT", carol);
        assertEquals(true, sim.get("stoppedByResponse"));
        assertTrue(employeeRepo.findById(carol.id).orElseThrow().isBanned());

        mvc.perform(get("/api/admin/alerts?status=&severity=CRITICAL").session(adminSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.username=='carol')].severity", hasItem("CRITICAL")))
                .andExpect(jsonPath("$[?(@.username=='carol')].responseAction", hasItem("ACCOUNT_BANNED")));
    }
}
