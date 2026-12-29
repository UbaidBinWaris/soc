package io.github.ubaidbinwaris.soc.load

enum class Verdict {
    /** Works in the background although the user has not opened it lately. */
    NEEDLESS,

    /** In use, but costs a lot in the background. */
    HEAVY,

    /** Some background work, not enough to feel. */
    LIGHT,
    QUIET,

    /** Android needs it, or the user picked it as keyboard, home screen or VPN. */
    NEEDED,
}

enum class Cause {
    PROCESSOR,
    KEEPS_AWAKE,
    WAKES_PHONE,
    BACKGROUND_DATA,
    MEMORY,
    ALWAYS_RUNNING,
}

data class Judgement(val verdict: Verdict, val causes: List<Cause>, val score: Double)

/**
 * Decides which apps slow the phone down.
 *
 * Paused processes never count: Android keeps them only to open apps faster. The limits for
 * waking the phone and keeping it awake are the ones Google Play uses to call an app's
 * behaviour excessive: 10 wake-ups an hour, and 2 hours held awake in a day.
 */
object Judge {
    private const val HOUR_MS = 3_600_000.0
    private const val DAY_MS = 86_400_000L

    /** Below this, one busy minute would look like a bad habit. */
    const val RELIABLE_PERIOD_MS = 3_600_000L

    private class Limit(val cause: Cause, val some: Double, val heavy: Double)

    private val processor = Limit(Cause.PROCESSOR, some = 18_000.0, heavy = 72_000.0)
    private val awake = Limit(Cause.KEEPS_AWAKE, some = 60_000.0, heavy = 300_000.0)
    private val wakeUps = Limit(Cause.WAKES_PHONE, some = 3.0, heavy = 10.0)
    private val data = Limit(Cause.BACKGROUND_DATA, some = 5e6, heavy = 50e6)
    private val memory = Limit(Cause.MEMORY, some = 300e6, heavy = 1e9)

    fun judge(
        use: BatteryUse,
        periodMs: Long,
        processes: List<RunningProcess>,
        lastOpenedAgoMs: Long?,
        meantToBeOpened: Boolean,
        needed: Boolean,
    ): Judgement {
        val hours = periodMs.coerceAtLeast(RELIABLE_PERIOD_MS) / HOUR_MS
        val inBackground = processes.filter { it.state in BUSY_STATES }
        val unused = meantToBeOpened && (lastOpenedAgoMs == null || lastOpenedAgoMs > DAY_MS)

        val weights =
            listOf(
                    processor to use.backgroundCpuMs / hours,
                    awake to use.heldAwakeMs / hours,
                    wakeUps to use.wakeUps / hours,
                    data to use.backgroundBytes / hours,
                    memory to inBackground.sumOf { it.memoryBytes }.toDouble(),
                )
                .filter { (limit, value) -> value >= limit.some }
                .associate { (limit, value) -> limit.cause to value / limit.heavy }
                .toMutableMap()
        if (unused && inBackground.any { it.state == ProcessState.FOREGROUND_SERVICE }) {
            weights.putIfAbsent(Cause.ALWAYS_RUNNING, ALWAYS_RUNNING_WEIGHT)
        }

        val verdict =
            when {
                needed -> Verdict.NEEDED
                weights.isEmpty() -> Verdict.QUIET
                unused -> Verdict.NEEDLESS
                weights.values.any { it >= 1 } -> Verdict.HEAVY
                else -> Verdict.LIGHT
            }
        return Judgement(
            verdict,
            weights.entries.sortedByDescending { it.value }.map { it.key },
            weights.values.sum(),
        )
    }

    private const val ALWAYS_RUNNING_WEIGHT = 0.3
    private val BUSY_STATES = setOf(ProcessState.FOREGROUND_SERVICE, ProcessState.BACKGROUND)
}
