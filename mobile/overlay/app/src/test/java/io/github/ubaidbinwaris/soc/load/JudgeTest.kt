package io.github.ubaidbinwaris.soc.load

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class JudgeTest {
    private val hour = 3_600_000L
    private val busy =
        BatteryUse(cpuMs = 900_000, backgroundCpuMs = 900_000, heldAwakeMs = 100_000, wakeUps = 5)

    private fun judge(
        use: BatteryUse = BatteryUse(),
        periodMs: Long = 10 * hour,
        processes: List<RunningProcess> = emptyList(),
        openedAgoMs: Long? = hour,
        meantToBeOpened: Boolean = true,
        needed: Boolean = false,
    ) = Judge.judge(use, periodMs, processes, openedAgoMs, meantToBeOpened, needed)

    private fun process(state: ProcessState, memory: Long = 0) =
        RunningProcess(1, 10001, "app", state, memory, 0)

    @Test
    fun `busy in the background and not opened for a day is needless`() {
        val result = judge(busy, openedAgoMs = 25 * hour)
        assertEquals(Verdict.NEEDLESS, result.verdict)
        assertEquals(listOf(Cause.PROCESSOR), result.causes)
        assertEquals(Verdict.NEEDLESS, judge(busy, openedAgoMs = null).verdict)
    }

    @Test
    fun `the same work in an app the user opened is heavy`() {
        assertEquals(Verdict.HEAVY, judge(busy).verdict)
        assertEquals(Verdict.LIGHT, judge(busy, periodMs = 40 * hour).verdict)
        assertEquals(Verdict.QUIET, judge(busy, periodMs = 100 * hour).verdict)
    }

    @Test
    fun `an app that only works while on screen is quiet`() {
        val game = BatteryUse(cpuMs = 9 * hour, backgroundCpuMs = 0, onScreenMs = 3 * hour)
        assertEquals(Verdict.QUIET, judge(game).verdict)
    }

    @Test
    fun `paused processes never count`() {
        val paused = List(9) { process(ProcessState.PAUSED, memory = 1L shl 30) }
        assertEquals(Verdict.QUIET, judge(processes = paused, openedAgoMs = null).verdict)
        val working = judge(processes = listOf(process(ProcessState.BACKGROUND, 1L shl 30)))
        assertEquals(listOf(Cause.MEMORY), working.causes)
    }

    @Test
    fun `a service that never stops counts only when the app is unused`() {
        val service = listOf(process(ProcessState.FOREGROUND_SERVICE))
        assertEquals(Verdict.QUIET, judge(processes = service).verdict)
        val unused = judge(processes = service, openedAgoMs = null)
        assertEquals(Verdict.NEEDLESS, unused.verdict)
        assertEquals(listOf(Cause.ALWAYS_RUNNING), unused.causes)
    }

    @Test
    fun `a helper without a screen is judged only by what it costs`() {
        val service = listOf(process(ProcessState.FOREGROUND_SERVICE))
        fun helper(use: BatteryUse) =
            judge(use, processes = service, openedAgoMs = null, meantToBeOpened = false).verdict
        assertEquals(Verdict.QUIET, helper(BatteryUse()))
        assertEquals(Verdict.HEAVY, helper(busy))
    }

    @Test
    fun `apps the phone needs are never flagged but keep their score`() {
        val result = judge(busy, openedAgoMs = null, needed = true)
        assertEquals(Verdict.NEEDED, result.verdict)
        assertTrue(result.score > 1)
    }

    @Test
    fun `a short time on battery does not inflate the numbers`() {
        val minuteOfWork = BatteryUse(cpuMs = 10_000, backgroundCpuMs = 10_000)
        assertEquals(Verdict.QUIET, judge(minuteOfWork, periodMs = 60_000).verdict)
    }

    @Test
    fun `the heaviest cause comes first`() {
        val use = BatteryUse(heldAwakeMs = 10 * hour, wakeUps = 40)
        assertEquals(listOf(Cause.KEEPS_AWAKE, Cause.WAKES_PHONE), judge(use).causes)
    }
}
