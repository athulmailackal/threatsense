package com.threatsense.detection;

/**
 * One suspicious indicator found while analysing an event.
 *
 * @param rule        short code, e.g. "NEW_DEVICE"
 * @param points      weight added to the risk score
 * @param description sentence shown to the administrator (the "why" of the alert)
 */
public record Finding(String rule, int points, String description) { }
