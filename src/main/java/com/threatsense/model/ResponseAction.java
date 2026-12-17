package com.threatsense.model;

/** Automated security response chosen for an alert (see ResponseService). */
public enum ResponseAction {
    LOGGED,              // LOW      : just recorded
    ADMIN_NOTIFIED,      // MEDIUM   : administrators are notified in the dashboard
    SESSION_TERMINATED,  // HIGH     : user is logged out / login blocked + admin notified
    ACCOUNT_LOCKED,      // legacy temporary restriction
    ACCOUNT_BANNED       // CRITICAL (80+) : account automatically banned + admin notified
}
