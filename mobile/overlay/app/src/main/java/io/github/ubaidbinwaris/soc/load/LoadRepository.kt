package io.github.ubaidbinwaris.soc.load

import android.Manifest
import android.app.AppOpsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

data class AppLoad(
    val uid: Int,
    /** Null for the parts of Android that are not apps. */
    val packageName: String?,
    val label: String,
    val preinstalled: Boolean,
    /** False for helpers without a screen, which nobody can open. */
    val openable: Boolean,
    val use: BatteryUse,
    val processes: List<RunningProcess>,
    val dataUses: List<DataUse>,
    val lastOpenedAgoMs: Long?,
    val judgement: Judgement,
) {
    val working: List<RunningProcess>
        get() = processes.filter { it.state != ProcessState.PAUSED }

    val workingMemoryBytes: Long
        get() = working.sumOf { it.memoryBytes }
}

data class PhoneLoad(val periodMs: Long, val apps: List<AppLoad>)

/** Collects what every app costs. Only reads; needs [hasAccess]. */
class LoadRepository(private val context: Context) {
    private val packages: PackageManager = context.packageManager

    fun hasAccess(): Boolean =
        granted(Manifest.permission.DUMP) && granted(ACROSS_PROFILES) && canSeeUsage()

    private fun granted(permission: String): Boolean =
        context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    private fun canSeeUsage(): Boolean {
        val ops = context.getSystemService(AppOpsManager::class.java)
        @Suppress("DEPRECATION")
        val mode =
            ops.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        return if (mode == AppOpsManager.MODE_DEFAULT) {
            granted(Manifest.permission.PACKAGE_USAGE_STATS)
        } else {
            mode == AppOpsManager.MODE_ALLOWED
        }
    }

    suspend fun load(): PhoneLoad =
        withContext(Dispatchers.IO) {
            coroutineScope {
                val battery = async {
                    val share = report("batterystats", "--charged", read = ReportParsers::backgroundCpuShare)
                    report("batterystats", "-c", "--charged") { ReportParsers.batteryUse(it, share) }
                        // An answer in a form this app cannot read must not look like a quiet phone.
                        .also { if (it.byUid.isEmpty()) throw IOException("no battery use found") }
                }
                val processes = async {
                    report("activity", "processes", read = ReportParsers::processes)
                }
                val dataUses = async { report("appops", read = ReportParsers::dataUse) }
                val opened = async { lastOpened() }
                combine(battery.await(), processes.await(), dataUses.await(), opened.await())
            }
        }

    private fun <T> report(vararg what: String, read: (Sequence<String>) -> T): T {
        val process =
            ProcessBuilder("/system/bin/dumpsys", "-t", "$REPORT_TIMEOUT_S", *what)
                .redirectErrorStream(true)
                .start()
        try {
            return process.inputStream.bufferedReader().useLines { lines ->
                read(
                    lines.onEach {
                        // Android answers refusals as text, with a normal exit code.
                        if (REFUSALS.any(it::startsWith)) {
                            throw IOException("${what.first()}: $it")
                        }
                    }
                )
            }
        } finally {
            if (!process.waitFor(1, TimeUnit.SECONDS)) process.destroy()
        }
    }

    /** How long ago each package was last on screen, looking back three months. */
    private fun lastOpened(): Map<String, Long> {
        val now = System.currentTimeMillis()
        val since = now - TimeUnit.DAYS.toMillis(LOOK_BACK_DAYS)
        return context
            .getSystemService(UsageStatsManager::class.java)
            .queryAndAggregateUsageStats(since, now)
            .mapValues { (_, stats) ->
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) stats.lastTimeVisible
                else stats.lastTimeUsed
            }
            .filterValues { it > since }
            .mapValues { (_, at) -> (now - at).coerceAtLeast(0) }
    }

    private fun combine(
        battery: BatteryReport,
        processes: List<RunningProcess>,
        dataUses: Map<Int, List<DataUse>>,
        opened: Map<String, Long>,
    ): PhoneLoad {
        val installed =
            packages.getInstalledApplications(0).groupBy { it.uid }.mapValues { (_, apps) ->
                // Apps that share a number are one app to Android; name it after the one
                // the user can open.
                apps.sortedByDescending(::openable)
            }
        val running = processes.groupBy { it.uid }
        val neededPackages = neededPackages()

        val (apps, system) =
            (battery.byUid.keys + running.keys + dataUses.keys + installed.keys).partition {
                it % UIDS_PER_USER in Process.FIRST_APPLICATION_UID..Process.LAST_APPLICATION_UID
            }

        val loads = apps.map { uid ->
            // The same app in a work profile or Secure Folder has another uid.
            val info =
                installed[uid]
                    ?: installed[uid % UIDS_PER_USER + Process.myUid() / UIDS_PER_USER * UIDS_PER_USER]
            val main = info?.first()
            val names = info.orEmpty().map { it.packageName }
            val use = battery.byUid[uid] ?: BatteryUse()
            val own = running[uid].orEmpty()
            val lastOpened =
                (names.mapNotNull(opened::get) + listOfNotNull(battery.periodMs.takeIf { use.onScreenMs > 0 }))
                    .minOrNull()
            val preinstalled = main != null && main.flags and ApplicationInfo.FLAG_SYSTEM != 0
            val openable = main != null && openable(main)
            AppLoad(
                uid = uid,
                packageName = main?.packageName,
                label =
                    main?.let { packages.getApplicationLabel(it).toString() }
                        ?: own.firstOrNull()?.name
                        ?: "$uid",
                preinstalled = preinstalled,
                openable = openable,
                use = use,
                processes = own,
                dataUses = dataUses[uid].orEmpty(),
                lastOpenedAgoMs = lastOpened,
                judgement =
                    Judge.judge(
                        use,
                        battery.periodMs,
                        own,
                        lastOpened,
                        // Parts of Android have no icon; an app from elsewhere without one is
                        // still expected to be of use.
                        meantToBeOpened = openable || !preinstalled,
                        needed =
                            names.any { it in neededPackages } ||
                                own.any { it.state == ProcessState.ALWAYS_ON },
                    ),
            )
        }
        return PhoneLoad(battery.periodMs, loads + systemLoad(system, battery, running))
    }

    /** Everything that is part of Android itself, as one entry. */
    private fun systemLoad(
        uids: List<Int>,
        battery: BatteryReport,
        running: Map<Int, List<RunningProcess>>,
    ): AppLoad {
        val uses = uids.mapNotNull { battery.byUid[it] }
        val use =
            BatteryUse(
                cpuMs = uses.sumOf { it.cpuMs },
                backgroundCpuMs = uses.sumOf { it.backgroundCpuMs },
                heldAwakeMs = uses.sumOf { it.heldAwakeMs },
                wakeUps = uses.sumOf { it.wakeUps },
                jobRuns = uses.sumOf { it.jobRuns },
                receivedBytes = uses.sumOf { it.receivedBytes },
                sentBytes = uses.sumOf { it.sentBytes },
            )
        val processes = uids.flatMap { running[it].orEmpty() }
        return AppLoad(
            uid = Process.SYSTEM_UID,
            packageName = null,
            label = "Android",
            preinstalled = true,
            openable = false,
            use = use,
            processes = processes,
            dataUses = emptyList(),
            lastOpenedAgoMs = null,
            judgement =
                Judge.judge(
                    use,
                    battery.periodMs,
                    processes,
                    lastOpenedAgoMs = null,
                    meantToBeOpened = false,
                    needed = true,
                ),
        )
    }

    private fun openable(app: ApplicationInfo): Boolean =
        packages.getLaunchIntentForPackage(app.packageName) != null

    /** Apps the phone cannot do without: calling them needless would be bad advice. */
    private fun neededPackages(): Set<String> {
        val home = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val chosen =
            listOf(Settings.Secure.DEFAULT_INPUT_METHOD, ASSISTANT).mapNotNull {
                Settings.Secure.getString(context.contentResolver, it)?.substringBefore('/')
            }
        return chosen.toSet() + setOfNotNull(
            context.packageName,
            PLAY_SERVICES,
            packages
                .resolveActivity(home, PackageManager.MATCH_DEFAULT_ONLY)
                ?.activityInfo
                ?.packageName,
        )
    }

    companion object {
        /** The battery report lists the apps of every profile on the phone. */
        private const val ACROSS_PROFILES = "android.permission.INTERACT_ACROSS_USERS"

        /** Android gives these only when a computer asks: `adb shell pm grant`. */
        val PERMISSIONS =
            listOf(
                Manifest.permission.DUMP,
                Manifest.permission.PACKAGE_USAGE_STATS,
                ACROSS_PROFILES,
            )

        private val REFUSALS = listOf("Permission Denial", "Security exception", "Can't find service")

        /** Settings.Secure.ASSISTANT, which is not public. */
        private const val ASSISTANT = "assistant"
        private const val PLAY_SERVICES = "com.google.android.gms"
        private const val UIDS_PER_USER = 100_000
        private const val REPORT_TIMEOUT_S = 20
        private const val LOOK_BACK_DAYS = 90L
    }
}
