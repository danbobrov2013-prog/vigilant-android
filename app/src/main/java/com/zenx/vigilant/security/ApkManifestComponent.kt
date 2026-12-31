package com.zenx.vigilant.security

data class ApkManifestComponent(
    val type: String,
    val name: String,
    val exported: Boolean,
    val permission: String?
)
