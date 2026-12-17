package com.threatsense.service;

import jakarta.servlet.http.HttpServletRequest;

/** Helpers that extract the IP address and a readable device name from an HTTP request. */
public final class ClientInfo {
    private ClientInfo() { }

    public static String ip(HttpServletRequest req) {
        // Behind a proxy the real client address is in X-Forwarded-For.
        String fwd = req.getHeader("X-Forwarded-For");
        if (fwd != null && !fwd.isBlank()) return fwd.split(",")[0].trim();
        return req.getRemoteAddr();
    }

    /** Turns a long User-Agent string into something like "Chrome on Windows". */
    public static String device(HttpServletRequest req) {
        String ua = req.getHeader("User-Agent");
        if (ua == null || ua.isBlank()) return "Unknown device";

        String browser = "Unknown browser";
        if (ua.contains("Edg/")) browser = "Edge";
        else if (ua.contains("OPR/") || ua.contains("Opera")) browser = "Opera";
        else if (ua.contains("Firefox/")) browser = "Firefox";
        else if (ua.contains("Chrome/")) browser = "Chrome";
        else if (ua.contains("Safari/")) browser = "Safari";
        else if (ua.contains("curl")) browser = "curl";

        String os = "Unknown OS";
        if (ua.contains("Windows")) os = "Windows";
        else if (ua.contains("Android")) os = "Android";      // check before Linux (Android UAs say Linux)
        else if (ua.contains("iPhone") || ua.contains("iPad")) os = "iOS";
        else if (ua.contains("Mac OS X") || ua.contains("Macintosh")) os = "macOS";
        else if (ua.contains("Linux")) os = "Linux";

        return browser + " on " + os;
    }
}
