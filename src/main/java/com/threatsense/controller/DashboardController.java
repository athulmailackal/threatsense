package com.threatsense.controller;

import com.threatsense.service.StatsService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** Read-only data for the admin dashboard's overview tab and activity monitor. */
@RestController
@RequestMapping("/api/admin")
public class DashboardController {
    private final StatsService stats;

    public DashboardController(StatsService stats) {
        this.stats = stats;
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() { return stats.summary(); }

    @GetMapping("/charts")
    public Map<String, Object> charts() { return stats.charts(); }

    @GetMapping("/activity")
    public List<Map<String, Object>> activity() { return stats.recentActivity(); }
}
