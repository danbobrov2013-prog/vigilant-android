package com.zenx.vigilant.security

data class AppFinding(
    val label: String,
    val packageName: String,
    val riskLevel: String,
    val reason: String,
    val sha256: String
)
