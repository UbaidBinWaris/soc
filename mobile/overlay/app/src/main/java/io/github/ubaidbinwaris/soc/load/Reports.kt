package io.github.ubaidbinwaris.soc.load

/** What one app did while the phone ran on battery, since the last full charge. */
data class BatteryUse(
    val cpuMs: Long = 0,
    /** Part of [cpuMs] spent while the app was not on screen. */
    val backgroundCpuMs: Long = 0,
    val onScreenMs: Long = 0,
    val foregroundServiceMs: Long = 0,
    /** Time the app kept the phone from sleeping while the screen was off. */
    val heldAwakeMs: Long = 0,
    val wakeUps: Int = 0,
    val jobRuns: Int = 0,
    val receivedBytes: Long = 0,
    val sentBytes: Long = 0,
    /** Traffic Android counts as background. It leaves out apps that run a service. */
    val countedBackgroundBytes: Long = 0,
) {
    val backgroundBytes: Long
        get() = if (onScreenMs == 0L) receivedBytes + sentBytes else countedBackgroundBytes
}

data class BatteryReport(val periodMs: Long, val byUid: Map<Int, BatteryUse>)

enum class ProcessState {
    ON_SCREEN,
    FOREGROUND_SERVICE,
    BACKGROUND,
    ALWAYS_ON,

    /** Kept in memory but paused by Android. Costs memory, not speed. */
    PAUSED,
}

data class RunningProcess(
    val pid: Int,
    val uid: Int,
    val name: String,
    val state: ProcessState,
    val memoryBytes: Long,
    val runningMs: Long,
)

enum class DataKind {
    LOCATION,
    MICROPHONE,
    CAMERA,
    CONTACTS,
    MESSAGES,
    CALL_HISTORY,
    CALENDAR,
    PHOTOS_AND_FILES,
    CLIPBOARD,
    PHONE_IDENTITY,
    ACCOUNTS,
    HEALTH,
    MOVEMENT,
    NOTIFICATIONS,
    NEARBY_DEVICES,
}

/** The last time an app used one kind of personal data. */
data class DataUse(val kind: DataKind, val agoMs: Long, val whileClosed: Boolean)
