package com.zenx.vigilant.security

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class ScanRecord(
    val timestamp: Long,
    val checkedApps: Int,
    val attentionCount: Int,
    val highRiskCount: Int
)

class ScanHistoryStore(context: Context) {
    private val prefs = context.getSharedPreferences("vigilant_scan_history", Context.MODE_PRIVATE)

    fun save(record: ScanRecord) {
        val records = load().toMutableList()
        records.add(0, record)
        val json = JSONArray()
        records.take(50).forEach {
            json.put(JSONObject().apply {
                put("timestamp", it.timestamp)
                put("checkedApps", it.checkedApps)
                put("attentionCount", it.attentionCount)
                put("highRiskCount", it.highRiskCount)
            })
        }
        prefs.edit().putString("records", json.toString()).apply()
    }

    fun load(): List<ScanRecord> = runCatching {
        val json = JSONArray(prefs.getString("records", "[]") ?: "[]")
        (0 until json.length()).map { index ->
            val item = json.getJSONObject(index)
            ScanRecord(
                timestamp = item.optLong("timestamp"),
                checkedApps = item.optInt("checkedApps"),
                attentionCount = item.optInt("attentionCount"),
                highRiskCount = item.optInt("highRiskCount")
            )
        }
    }.getOrDefault(emptyList())
}
