package io.github.ubaidbinwaris.soc.load

import android.content.Context
import android.text.format.Formatter
import com.celzero.bravedns.R

/** Puts the numbers into words. */
class LoadText(private val context: Context) {
    private val separator = context.getString(R.string.soc_load_separator)

    fun rowDetail(app: AppLoad, filter: LoadFilter): String =
        when (filter) {
            LoadFilter.RUNNING -> running(app)
            LoadFilter.PERSONAL_DATA -> app.dataUses.take(MAX_PARTS).joinToString(separator, transform = ::dataUse)
            LoadFilter.SLOWING,
            LoadFilter.ALL -> causes(app)
        }

    private fun causes(app: AppLoad): String {
        val causes = app.judgement.causes.take(MAX_PARTS).map { cause(it, app) }
        val unopened =
            context.getString(R.string.soc_load_not_opened).takeIf {
                app.judgement.verdict == Verdict.NEEDLESS
            }
        return (listOfNotNull(unopened) + causes)
            .ifEmpty { listOf(context.getString(R.string.soc_load_nothing_notable)) }
            .joinToString(separator)
    }

    private fun cause(cause: Cause, app: AppLoad): String =
        when (cause) {
            Cause.PROCESSOR ->
                context.getString(R.string.soc_load_cause_processor, duration(app.use.backgroundCpuMs))
            Cause.KEEPS_AWAKE ->
                context.getString(R.string.soc_load_cause_awake, duration(app.use.heldAwakeMs))
            Cause.WAKES_PHONE ->
                context.resources.getQuantityString(
                    R.plurals.soc_load_cause_wakes,
                    app.use.wakeUps,
                    app.use.wakeUps,
                )
            Cause.BACKGROUND_DATA ->
                context.getString(R.string.soc_load_cause_data, size(app.use.backgroundBytes))
            Cause.MEMORY ->
                context.getString(R.string.soc_load_cause_memory, size(app.workingMemoryBytes))
            Cause.ALWAYS_RUNNING -> context.getString(R.string.soc_load_cause_always)
        }

    private fun running(app: AppLoad): String {
        val working = app.working
        val state = context.getString(state(working.minOf { it.state }))
        val memory = app.workingMemoryBytes.takeIf { it > 0 }?.let(::size)
        val since = working.maxOf { it.runningMs }.takeIf { it > 0 }?.let {
            context.getString(R.string.soc_load_running_for, duration(it))
        }
        return listOfNotNull(state, memory, since).joinToString(separator)
    }

    fun state(state: ProcessState): Int =
        when (state) {
            ProcessState.ON_SCREEN -> R.string.soc_load_state_screen
            ProcessState.FOREGROUND_SERVICE -> R.string.soc_load_state_service
            ProcessState.BACKGROUND -> R.string.soc_load_state_background
            ProcessState.ALWAYS_ON -> R.string.soc_load_state_always
            ProcessState.PAUSED -> R.string.soc_load_state_paused
        }

    fun verdict(verdict: Verdict): Int =
        when (verdict) {
            Verdict.NEEDLESS -> R.string.soc_load_verdict_needless
            Verdict.HEAVY -> R.string.soc_load_verdict_heavy
            Verdict.LIGHT -> R.string.soc_load_verdict_light
            Verdict.QUIET -> R.string.soc_load_verdict_quiet
            Verdict.NEEDED -> R.string.soc_load_verdict_needed
        }

    /** The theme colour that goes with a verdict. The words always say the same. */
    fun verdictColor(verdict: Verdict): Int =
        when (verdict) {
            Verdict.NEEDLESS -> R.attr.accentBad
            Verdict.HEAVY -> R.attr.accentWarning
            else -> R.attr.colorOnSurfaceVariant
        }

    fun dataKind(kind: DataKind): String =
        context.getString(
            when (kind) {
                DataKind.LOCATION -> R.string.soc_load_data_location
                DataKind.MICROPHONE -> R.string.soc_load_data_microphone
                DataKind.CAMERA -> R.string.soc_load_data_camera
                DataKind.CONTACTS -> R.string.soc_load_data_contacts
                DataKind.MESSAGES -> R.string.soc_load_data_messages
                DataKind.CALL_HISTORY -> R.string.soc_load_data_calls
                DataKind.CALENDAR -> R.string.soc_load_data_calendar
                DataKind.PHOTOS_AND_FILES -> R.string.soc_load_data_files
                DataKind.CLIPBOARD -> R.string.soc_load_data_clipboard
                DataKind.PHONE_IDENTITY -> R.string.soc_load_data_identity
                DataKind.ACCOUNTS -> R.string.soc_load_data_accounts
                DataKind.HEALTH -> R.string.soc_load_data_health
                DataKind.MOVEMENT -> R.string.soc_load_data_movement
                DataKind.NOTIFICATIONS -> R.string.soc_load_data_notifications
                DataKind.NEARBY_DEVICES -> R.string.soc_load_data_nearby
            }
        )

    private fun dataUse(use: DataUse): String = "${dataKind(use.kind)} ${dataUseTime(use)}"

    fun dataUseTime(use: DataUse): String =
        context.getString(
            if (use.whileClosed) R.string.soc_load_ago_closed else R.string.soc_load_ago,
            duration(use.agoMs),
        )

    fun size(bytes: Long): String = Formatter.formatShortFileSize(context, bytes)

    fun duration(ms: Long): String {
        val seconds = ms / 1000
        val minutes = seconds / 60
        val hours = minutes / 60
        val days = hours / 24
        return when {
            days > 1 -> context.getString(R.string.soc_load_days, days)
            hours > 0 -> context.getString(R.string.soc_load_hours, hours, minutes % 60)
            minutes > 0 -> context.getString(R.string.soc_load_minutes, minutes)
            else -> context.getString(R.string.soc_load_seconds, seconds)
        }
    }

    private companion object {
        const val MAX_PARTS = 2
    }
}
