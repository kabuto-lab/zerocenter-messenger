package network.me55.app

import android.content.Context
import android.os.SystemClock
import android.util.Log
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequest
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * Collects messages from the keeper while the application is closed.
 *
 * Android decides when: every 15 minutes at best, hours apart while the phone
 * sleeps or the application is rarely opened, never after "Force stop" until
 * the next launch. This is a catch-up, not instant delivery.
 */
class CatchUpWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        // The visible UI and the Service after it already keep a node running,
        // but the Service may end at any moment. Only the UI makes this needless.
        if (UiPresence.shared.visible) return Result.success()
        AlwaysOn.startIfEnabled(applicationContext)
        try {
            if (!NodeRuntime.acquireWork(applicationContext, CatchUpPlan.START_MS)) {
                Log.w(TAG, "Background check: node did not start")
                return Result.success()
            }
            val plan = CatchUpPlan(SystemClock.elapsedRealtime())
            while (!isStopped) {
                val end = plan.next(SystemClock.elapsedRealtime(), NodeRuntime.networkStatus())
                if (end != null) {
                    Log.i(TAG, "Background check finished: $end")
                    break
                }
                Thread.sleep(CatchUpPlan.POLL_MS)
            }
        } catch (e: Throwable) {
            // The next period tries again. A retry here would only add wake-ups.
            Log.w(TAG, "Background check failed: ${e.javaClass.simpleName}")
        } finally {
            NodeRuntime.releaseWork()
        }
        return Result.success()
    }

    companion object {
        private const val TAG = "ME55CatchUp"
        private const val NAME = "me55_catch_up"

        /** Android's own minimum for periodic work. */
        private const val PERIOD_MINUTES = 15L

        fun schedule(context: Context) {
            try {
                val request = PeriodicWorkRequest.Builder(
                    CatchUpWorker::class.java, PERIOD_MINUTES, TimeUnit.MINUTES
                )
                    .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                    // The first run would otherwise start together with the UI.
                    .setInitialDelay(PERIOD_MINUTES, TimeUnit.MINUTES)
                    .build()
                // KEEP: opening the application must not postpone the check.
                WorkManager.getInstance(context)
                    .enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.KEEP, request)
            } catch (e: Exception) {
                Log.e(TAG, "Background check is not scheduled: ${e.javaClass.simpleName}")
            }
        }
    }
}
