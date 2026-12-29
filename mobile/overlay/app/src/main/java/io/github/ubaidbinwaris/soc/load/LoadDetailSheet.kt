package io.github.ubaidbinwaris.soc.load

import android.content.Intent
import android.content.res.Configuration
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.os.bundleOf
import androidx.core.view.isVisible
import androidx.fragment.app.activityViewModels
import com.celzero.bravedns.R
import com.celzero.bravedns.databinding.SocRowFactBinding
import com.celzero.bravedns.databinding.SocSheetLoadBinding
import com.celzero.bravedns.service.PersistentState
import com.celzero.bravedns.ui.activity.AppInfoActivity
import com.celzero.bravedns.ui.bottomsheet.BaseBottomSheetDialogFragment
import com.celzero.bravedns.util.Themes
import com.celzero.bravedns.util.UIUtils.fetchColor
import com.celzero.bravedns.util.UIUtils.openAndroidAppInfo
import com.celzero.bravedns.util.Utilities
import org.koin.android.ext.android.inject

/** Everything known about one app, and the two places to act on it. */
class LoadDetailSheet : BaseBottomSheetDialogFragment() {
    private val persistentState by inject<PersistentState>()
    private val model: LoadViewModel by activityViewModels()
    private var binding: SocSheetLoadBinding? = null

    override fun getTheme(): Int = Themes.getBottomSheetCurrentTheme(isDark(), persistentState.theme)

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View = SocSheetLoadBinding.inflate(inflater, container, false).also { binding = it }.root

    override fun onStart() {
        super.onStart()
        dialog?.window?.let {
            Themes.applyBottomSheetSystemBarAppearance(it, isDark(), persistentState.theme)
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        binding = null
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val app = model.app(requireArguments().getInt(UID))
        val b = binding
        // Nothing to show when Android restored the sheet after ending the app.
        if (app == null || b == null) {
            dismissAllowingStateLoss()
            return
        }
        val text = LoadText(requireContext())
        val verdict = app.judgement.verdict

        b.icon.setImageDrawable(
            app.packageName?.let { Utilities.getIcon(requireContext(), it, app.label) }
                ?: Utilities.getDefaultIcon(requireContext())
        )
        b.name.text = app.label
        b.verdict.setText(text.verdict(verdict))
        b.verdict.setTextColor(fetchColor(requireContext(), text.verdictColor(verdict)))
        b.advice.setText(advice(app))
        showBatteryFacts(b.batteryFacts, app, text)
        showProcesses(b.processes, app, text)
        showDataUses(b.dataUses, app, text)

        b.openSettings.isVisible = app.packageName != null
        b.openSettings.setOnClickListener { openAndroidAppInfo(requireContext(), app.packageName) }
        b.openFirewall.isVisible = app.packageName != null
        b.openFirewall.setOnClickListener {
            startActivity(
                Intent(requireContext(), AppInfoActivity::class.java)
                    .putExtra(AppInfoActivity.INTENT_UID, app.uid)
                    .putExtra(AppInfoActivity.INTENT_PACKAGE_NAME, app.packageName)
            )
        }
    }

    private fun advice(app: AppLoad): Int =
        when (app.judgement.verdict) {
            Verdict.NEEDLESS ->
                if (app.preinstalled) R.string.soc_load_advice_needless_preinstalled
                else R.string.soc_load_advice_needless
            Verdict.HEAVY -> R.string.soc_load_advice_heavy
            Verdict.LIGHT -> R.string.soc_load_advice_light
            Verdict.QUIET -> R.string.soc_load_advice_quiet
            Verdict.NEEDED -> R.string.soc_load_advice_needed
        }

    private fun showBatteryFacts(into: ViewGroup, app: AppLoad, text: LoadText) {
        val use = app.use
        if (app.openable) {
            val opened =
                app.lastOpenedAgoMs?.let { getString(R.string.soc_load_ago, text.duration(it)) }
            fact(
                into,
                getString(R.string.soc_load_fact_opened),
                opened ?: getString(R.string.soc_load_fact_never),
            )
            fact(into, getString(R.string.soc_load_fact_screen), text.duration(use.onScreenMs))
        }
        fact(into, getString(R.string.soc_load_fact_cpu), text.duration(use.backgroundCpuMs))
        fact(into, getString(R.string.soc_load_fact_awake), text.duration(use.heldAwakeMs))
        fact(into, getString(R.string.soc_load_fact_wakes), "${use.wakeUps}×")
        fact(into, getString(R.string.soc_load_fact_jobs), "${use.jobRuns}×")
        fact(into, getString(R.string.soc_load_fact_data), text.size(use.backgroundBytes))
        fact(into, getString(R.string.soc_load_fact_sent), text.size(use.sentBytes))
    }

    private fun showProcesses(into: ViewGroup, app: AppLoad, text: LoadText) {
        if (app.processes.isEmpty()) {
            fact(into, getString(R.string.soc_load_no_processes), "")
        }
        app.processes
            .sortedWith(compareBy<RunningProcess> { it.state }.thenByDescending { it.memoryBytes })
            .take(MAX_PROCESSES)
            .forEach {
                val memory = if (it.memoryBytes > 0) " · ${text.size(it.memoryBytes)}" else ""
                fact(into, shortName(it.name, app.packageName), getString(text.state(it.state)) + memory)
            }
    }

    /** "com.example.app:push" says no more than ":push" under the app's own heading. */
    private fun shortName(process: String, packageName: String?): String =
        if (packageName != null && process.startsWith("$packageName:")) {
            process.substringAfter(':').substringBefore(':')
        } else {
            process
        }

    private fun showDataUses(into: ViewGroup, app: AppLoad, text: LoadText) {
        if (app.dataUses.isEmpty()) fact(into, getString(R.string.soc_load_no_data), "")
        app.dataUses.forEach { fact(into, text.dataKind(it.kind), text.dataUseTime(it)) }
    }

    private fun fact(into: ViewGroup, label: String, value: String) {
        val row = SocRowFactBinding.inflate(layoutInflater, into, true)
        row.label.text = label
        row.value.text = value
    }

    private fun isDark(): Boolean =
        resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
            Configuration.UI_MODE_NIGHT_YES

    companion object {
        private const val UID = "uid"
        private const val MAX_PROCESSES = 12

        fun of(uid: Int): LoadDetailSheet = LoadDetailSheet().apply { arguments = bundleOf(UID to uid) }
    }
}
