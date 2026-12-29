package io.github.ubaidbinwaris.soc.load

import android.content.ClipData
import android.content.ClipboardManager
import android.content.res.Configuration
import android.os.Bundle
import android.widget.Toast
import androidx.activity.viewModels
import androidx.core.view.WindowInsetsControllerCompat
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.celzero.bravedns.R
import com.celzero.bravedns.databinding.SocActivityLoadBinding
import com.celzero.bravedns.service.PersistentState
import com.celzero.bravedns.ui.BaseActivity
import com.celzero.bravedns.util.SnackbarHelper.applySystemBarEdgeInsets
import com.celzero.bravedns.util.Themes
import com.celzero.bravedns.util.Utilities.isAtleastQ
import com.celzero.bravedns.util.handleFrostEffectIfNeeded
import dev.androidbroadcast.vbpd.viewBinding
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import org.koin.android.ext.android.inject

/** Shows which apps slow the phone, what is working now, and who used personal data. */
class LoadActivity : BaseActivity(R.layout.soc_activity_load) {
    private val b by viewBinding(SocActivityLoadBinding::bind)
    private val persistentState by inject<PersistentState>()
    private val model: LoadViewModel by viewModels()
    private val text by lazy { LoadText(this) }
    private val adapter by lazy {
        LoadAdapter(text) { LoadDetailSheet.of(it.uid).show(supportFragmentManager, "detail") }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        theme.applyStyle(Themes.getCurrentTheme(isDark(), persistentState.theme), true)
        super.onCreate(savedInstanceState)
        b.root.applySystemBarEdgeInsets()
        handleFrostEffectIfNeeded(persistentState.theme)
        if (isAtleastQ()) {
            WindowInsetsControllerCompat(window, window.decorView).isAppearanceLightNavigationBars =
                Themes.isActivityLightTheme(isDark(), persistentState.theme)
            window.isNavigationBarContrastEnforced = false
        }

        b.list.layoutManager = LinearLayoutManager(this)
        b.list.adapter = adapter
        b.refresh.setOnRefreshListener { model.refresh() }
        b.retry.setOnClickListener { model.refresh() }
        b.setupCommands.text = setupCommands()
        b.setupCopy.setOnClickListener { copySetupCommands() }
        b.filters.check(chipOf(model.filter.value))
        b.filters.setOnCheckedStateChangeListener { _, checked ->
            LoadFilter.entries.firstOrNull { chipOf(it) == checked.firstOrNull() }?.let {
                model.filter.value = it
            }
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(model.state, model.filter, ::Pair).collect { (state, filter) ->
                    show(state, filter)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // The user may come back from stopping an app, or from giving access.
        model.refresh()
    }

    private fun show(state: LoadState, filter: LoadFilter) {
        val ready = state as? LoadState.Ready
        val apps = ready?.let { filter.apply(it.phone.apps) }.orEmpty()

        b.loading.isVisible = state is LoadState.Loading
        b.setup.isVisible = state is LoadState.NeedsSetup
        b.filterScroll.isVisible = ready != null
        b.about.isVisible = ready != null
        b.refresh.isVisible = ready != null
        b.refresh.isRefreshing = false
        b.message.isVisible = state is LoadState.Failed || (ready != null && apps.isEmpty())
        b.retry.isVisible = state is LoadState.Failed

        b.messageText.setText(if (state is LoadState.Failed) R.string.soc_load_failed else empty(filter))
        b.about.text = about(filter, ready?.phone?.periodMs ?: 0)
        adapter.show(apps, filter)
    }

    private fun about(filter: LoadFilter, periodMs: Long): String =
        when (filter) {
            LoadFilter.SLOWING ->
                getString(
                    if (periodMs < Judge.RELIABLE_PERIOD_MS) R.string.soc_load_about_slowing_short
                    else R.string.soc_load_about_slowing,
                    text.duration(periodMs),
                )
            LoadFilter.RUNNING -> getString(R.string.soc_load_about_running)
            LoadFilter.PERSONAL_DATA -> getString(R.string.soc_load_about_data)
            LoadFilter.ALL -> getString(R.string.soc_load_about_all)
        }

    private fun empty(filter: LoadFilter): Int =
        when (filter) {
            LoadFilter.RUNNING -> R.string.soc_load_empty_running
            LoadFilter.PERSONAL_DATA -> R.string.soc_load_empty_data
            else -> R.string.soc_load_empty_slowing
        }

    private fun chipOf(filter: LoadFilter): Int =
        when (filter) {
            LoadFilter.SLOWING -> R.id.filter_slowing
            LoadFilter.RUNNING -> R.id.filter_running
            LoadFilter.PERSONAL_DATA -> R.id.filter_data
            LoadFilter.ALL -> R.id.filter_all
        }

    private fun setupCommands(): String =
        LoadRepository.PERMISSIONS.joinToString("\n") {
            "adb shell pm grant $packageName $it"
        }

    private fun copySetupCommands() {
        getSystemService(ClipboardManager::class.java)
            .setPrimaryClip(ClipData.newPlainText(getString(R.string.soc_load_title), setupCommands()))
        Toast.makeText(this, R.string.soc_load_setup_copied, Toast.LENGTH_SHORT).show()
    }

    private fun isDark(): Boolean =
        resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
            Configuration.UI_MODE_NIGHT_YES
}
