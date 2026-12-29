package io.github.ubaidbinwaris.soc.load

/**
 * Turns the text of Android's own diagnostic reports into numbers per app.
 *
 * The text differs a little between Android versions and phone makers, so every parser
 * skips lines it does not know instead of failing.
 */
object ReportParsers {
    private const val UIDS_PER_USER = 100_000
    private const val FIRST_APP_ID = 10_000

    // batterystats -c: version, uid, "l" (since last charge), record type, values...
    private const val RECORD_VALUES_AT = 4

    // Values of the "nt" record, see BatteryStats.dumpCheckinLocked.
    private const val MOBILE_RECEIVED = 0
    private const val MOBILE_SENT = 1
    private const val WIFI_RECEIVED = 2
    private const val WIFI_SENT = 3
    private val BACKGROUND_TRAFFIC = 14..17

    // Values of the "st" record: time per process state.
    private const val STATE_TOP = 0

    private val DURATION_PART = Regex("""(\d+)(ms|d|h|m|s)""")
    private val POWER_UID = Regex("""^\s+U[Ii][Dd] (\S+?):\s""")
    private val CPU_POWER = Regex("""\bcpu(:\w+)?=([0-9.Ee+-]+)""")
    private val PROCESS_HEAD =
        Regex("""^  \*[A-Z]+\* UID (\d+) ProcessRecord\{\S+ (\d+):(.+)/(\S+)\}""")
    private val PROCESS_STATE = Regex("""\bcurProcState=(\d+)""")
    private val MEMORY = Regex("""\blast(?:Pss|Rss)=([0-9.]+)([KMGT]?)B?\b""")
    private val STARTED = Regex("""\bstartElapsedTime=-(\S+)""")
    private val OPS_UID = Regex("""^  Uid (\S+):""")
    private val OP = Regex("""^      ([A-Z][A-Z_0-9]+) \(""")
    private val OP_ACCESS = Regex("""Access: \[([a-z]+)-([a-z]+)] .*?\(-([^)]+)\)""")

    private val DATA_KINDS =
        mapOf(
            "COARSE_LOCATION" to DataKind.LOCATION,
            "FINE_LOCATION" to DataKind.LOCATION,
            "RECORD_AUDIO" to DataKind.MICROPHONE,
            "CAMERA" to DataKind.CAMERA,
            "READ_CONTACTS" to DataKind.CONTACTS,
            "READ_SMS" to DataKind.MESSAGES,
            "RECEIVE_SMS" to DataKind.MESSAGES,
            "READ_CALL_LOG" to DataKind.CALL_HISTORY,
            "READ_CALENDAR" to DataKind.CALENDAR,
            "READ_EXTERNAL_STORAGE" to DataKind.PHOTOS_AND_FILES,
            "MANAGE_EXTERNAL_STORAGE" to DataKind.PHOTOS_AND_FILES,
            "READ_MEDIA_IMAGES" to DataKind.PHOTOS_AND_FILES,
            "READ_MEDIA_VIDEO" to DataKind.PHOTOS_AND_FILES,
            "READ_MEDIA_AUDIO" to DataKind.PHOTOS_AND_FILES,
            "READ_CLIPBOARD" to DataKind.CLIPBOARD,
            "READ_PHONE_STATE" to DataKind.PHONE_IDENTITY,
            "READ_PHONE_NUMBERS" to DataKind.PHONE_IDENTITY,
            "READ_DEVICE_IDENTIFIERS" to DataKind.PHONE_IDENTITY,
            "GET_ACCOUNTS" to DataKind.ACCOUNTS,
            "BODY_SENSORS" to DataKind.HEALTH,
            "READ_HEART_RATE" to DataKind.HEALTH,
            "ACTIVITY_RECOGNITION" to DataKind.MOVEMENT,
            "ACCESS_NOTIFICATIONS" to DataKind.NOTIFICATIONS,
            "WIFI_SCAN" to DataKind.NEARBY_DEVICES,
            "BLUETOOTH_SCAN" to DataKind.NEARBY_DEVICES,
        )

    /** Reads `dumpsys batterystats -c --charged`. */
    fun batteryUse(lines: Sequence<String>, backgroundShare: Map<Int, Double>): BatteryReport {
        var periodMs = 0L
        val byUid = HashMap<Int, BatteryUse>()

        for (line in lines) {
            val fields = line.split(',')
            if (fields.size <= RECORD_VALUES_AT || fields[2] != "l") continue
            val uid = fields[1].toIntOrNull() ?: continue
            val values = fields.subList(RECORD_VALUES_AT, fields.size)
            fun number(at: Int): Long = values.getOrNull(at)?.toLongOrNull() ?: 0

            if (fields[3] == "bt") {
                periodMs = number(1)
                continue
            }
            val use = byUid[uid] ?: BatteryUse()
            byUid[uid] =
                when (fields[3]) {
                    "cpu" -> use.copy(cpuMs = number(0) + number(1))
                    "st" -> use.copy(onScreenMs = number(STATE_TOP))
                    "fgs" -> use.copy(foregroundServiceMs = number(0))
                    // Counted only while the screen is off. The second number, for the
                    // background, leaves out apps that run a service, so it is not used.
                    "awl" -> use.copy(heldAwakeMs = number(0))
                    // The name comes first and may hold anything, so count from the end.
                    "wua" -> use.copy(wakeUps = use.wakeUps + number(values.lastIndex).toInt())
                    "jb" -> use.copy(jobRuns = use.jobRuns + number(values.size - 3).toInt())
                    "nt" ->
                        use.copy(
                            receivedBytes = number(MOBILE_RECEIVED) + number(WIFI_RECEIVED),
                            sentBytes = number(MOBILE_SENT) + number(WIFI_SENT),
                            countedBackgroundBytes = BACKGROUND_TRAFFIC.sumOf { number(it) },
                        )
                    else -> continue
                }
        }
        return BatteryReport(
            periodMs,
            byUid.mapValues { (uid, use) ->
                use.copy(backgroundCpuMs = backgroundCpu(use, backgroundShare[uid]))
            },
        )
    }

    /**
     * Without a split from Android, only count what cannot come from normal use: everything
     * if the app was never on screen, else what is left after four busy cores while it was.
     */
    private fun backgroundCpu(use: BatteryUse, share: Double?): Long =
        if (share != null) (use.cpuMs * share).toLong()
        else (use.cpuMs - use.onScreenMs * 4).coerceAtLeast(0)

    /**
     * Reads `dumpsys batterystats --charged` for the part of each app's processor use that
     * happened off screen, from 0 to 1.
     */
    fun backgroundCpuShare(lines: Sequence<String>): Map<Int, Double> {
        val shares = HashMap<Int, Double>()
        var uid: Int? = null
        for (line in lines) {
            val head = POWER_UID.find(line)
            if (head != null) uid = parseUid(head.groupValues[1])
            val current = uid ?: continue
            if (current in shares) continue

            val power = CPU_POWER.findAll(line).associate { it.groupValues[1] to it.groupValues[2] }
            val total = power[""]?.toDoubleOrNull() ?: continue
            if (total <= 0 || power.size < 2) continue
            val onScreen = power[":fg"]?.toDoubleOrNull() ?: 0.0
            shares[current] = (1 - onScreen / total).coerceIn(0.0, 1.0)
        }
        return shares
    }

    /** Reads `dumpsys activity processes`. */
    fun processes(lines: Sequence<String>): List<RunningProcess> {
        val found = ArrayList<RunningProcess>()
        var current: RunningProcess? = null
        for (line in lines) {
            // Each process starts at two spaces; its details are indented further.
            if (line.length > 2 && line.startsWith("  ") && line[2] != ' ') {
                current?.let(found::add)
                current =
                    PROCESS_HEAD.find(line)?.let { head ->
                        val (uid, pid, name, owner) = head.destructured
                        RunningProcess(
                            pid = pid.toInt(),
                            // Isolated helper processes have their own uid; the owner is the app.
                            uid = parseUid(owner.substringBefore('i')) ?: uid.toInt(),
                            name = name,
                            state = ProcessState.PAUSED,
                            memoryBytes = 0,
                            runningMs = 0,
                        )
                    }
                continue
            }
            var process = current ?: continue
            PROCESS_STATE.find(line)?.let {
                process = process.copy(state = processState(it.groupValues[1].toInt()))
            }
            MEMORY.find(line)?.let {
                process = process.copy(memoryBytes = size(it.groupValues[1], it.groupValues[2]))
            }
            STARTED.find(line)?.let { process = process.copy(runningMs = duration(it.groupValues[1])) }
            current = process
        }
        current?.let(found::add)
        return found.filter { it.pid > 0 }
    }

    /** ActivityManager.PROCESS_STATE_*, unchanged since Android 10. */
    private fun processState(value: Int): ProcessState =
        when (value) {
            0, 1 -> ProcessState.ALWAYS_ON
            2, 3, 12 -> ProcessState.ON_SCREEN
            4, 5 -> ProcessState.FOREGROUND_SERVICE
            in 6..11 -> ProcessState.BACKGROUND
            else -> ProcessState.PAUSED
        }

    /** Reads `dumpsys appops`. Returns the latest use of each kind of data, newest first. */
    fun dataUse(lines: Sequence<String>): Map<Int, List<DataUse>> {
        val latest = HashMap<Int, HashMap<DataKind, DataUse>>()
        var uid: Int? = null
        var kind: DataKind? = null
        for (line in lines) {
            OPS_UID.find(line)?.let {
                uid = parseUid(it.groupValues[1])
                kind = null
            }
            OP.find(line)?.let { kind = DATA_KINDS[it.groupValues[1]] }
            val owner = uid ?: continue
            val data = kind ?: continue
            val (state, via, ago) = OP_ACCESS.find(line)?.destructured ?: continue
            // "tp" and "up" mean the app only passed the data on to another app, which has
            // its own entry.
            if (via == "tp" || via == "up") continue

            val use = DataUse(data, duration(ago), whileClosed = state in CLOSED_STATES)
            val known = latest.getOrPut(owner) { HashMap() }
            val before = known[data]
            if (before == null || use.agoMs < before.agoMs) known[data] = use
        }
        return latest.mapValues { (_, uses) -> uses.values.sortedBy { it.agoMs } }
    }

    private val CLOSED_STATES = setOf("bg", "cch", "fgsvc")

    /** "u0a123" is app 123 of user 0; system parts are plain numbers. */
    internal fun parseUid(text: String): Int? {
        text.toIntOrNull()?.let { return it }
        val match = Regex("""u(\d+)([as])(\d+)""").matchEntire(text) ?: return null
        val (user, type, id) = match.destructured
        val appId = if (type == "s") id.toInt() else FIRST_APP_ID + id.toInt()
        return user.toInt() * UIDS_PER_USER + appId
    }

    /** Reads Android's durations, such as "1d2h3m4s5ms". */
    internal fun duration(text: String): Long =
        DURATION_PART.findAll(text).sumOf { part ->
            val (amount, unit) = part.destructured
            amount.toLong() *
                when (unit) {
                    "d" -> 86_400_000L
                    "h" -> 3_600_000L
                    "m" -> 60_000L
                    "s" -> 1_000L
                    else -> 1L
                }
        }

    private fun size(amount: String, unit: String): Long {
        val power = "KMGT".indexOf(unit.ifEmpty { "-" }) + 1
        return ((amount.toDoubleOrNull() ?: 0.0) * Math.pow(1024.0, power.toDouble())).toLong()
    }
}
