package com.zenx.vigilant.security

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

object BackgroundScanScheduler {
    const val UNIQUE_WORK_NAME = "vigilant_periodic_local_scan"
    const val INTERVAL_HOURS = 24L

    fun setEnabled(context: Context, enabled: Boolean) {
        val manager = WorkManager.getInstance(context.applicationContext)
        if (!enabled) {
            manager.cancelUniqueWork(UNIQUE_WORK_NAME)
            return
        }

        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.NOT_REQUIRED)
            .setRequiresBatteryNotLow(true)
            .build()

        val request = PeriodicWorkRequestBuilder<BackgroundScanWorker>(
            INTERVAL_HOURS, TimeUnit.HOURS
        )
            .setConstraints(constraints)
            .addTag(UNIQUE_WORK_NAME)
            .build()

        manager.enqueueUniquePeriodicWork(
            UNIQUE_WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request
        )
    }
}

class BackgroundScanWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        return try {
            val findings = DeviceScanner(applicationContext).scan()
            val record = ScanRecord(
                timestamp = System.currentTimeMillis(),
                checkedApps = findings.size,
                attentionCount = findings.count { it.riskLevel == "Внимание" },
                highRiskCount = findings.count { it.riskLevel == "Высокий" }
            )
            ScanHistoryStore(applicationContext).save(record)
            Result.success()
        } catch (_: Exception) {
            Result.retry()
        }
    }
}
