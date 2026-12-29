package io.github.ubaidbinwaris.soc.load

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.celzero.bravedns.util.Logger
import java.io.IOException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

sealed interface LoadState {
    data object Loading : LoadState

    /** The one-time permission from a computer is missing. */
    data object NeedsSetup : LoadState

    data object Failed : LoadState

    data class Ready(val phone: PhoneLoad) : LoadState
}

enum class LoadFilter {
    SLOWING,
    RUNNING,
    PERSONAL_DATA,
    ALL;

    fun apply(apps: List<AppLoad>): List<AppLoad> =
        when (this) {
            SLOWING ->
                apps
                    .filter { it.judgement.verdict in SLOWING_VERDICTS }
                    .sortedWith(
                        compareBy<AppLoad> { it.judgement.verdict }
                            .thenByDescending { it.judgement.score }
                    )
            RUNNING ->
                apps.filter { it.working.isNotEmpty() }.sortedByDescending { it.workingMemoryBytes }
            PERSONAL_DATA ->
                apps.filter { it.dataUses.isNotEmpty() }.sortedBy { it.dataUses.first().agoMs }
            ALL -> apps.sortedBy { it.label.lowercase() }
        }

    private companion object {
        val SLOWING_VERDICTS = setOf(Verdict.NEEDLESS, Verdict.HEAVY, Verdict.LIGHT)
    }
}

class LoadViewModel(application: Application) : AndroidViewModel(application) {
    private val repository = LoadRepository(application)
    private val _state = MutableStateFlow<LoadState>(LoadState.Loading)
    private var loading: Job? = null

    val state: StateFlow<LoadState> = _state.asStateFlow()
    val filter = MutableStateFlow(LoadFilter.SLOWING)

    fun app(uid: Int): AppLoad? =
        (_state.value as? LoadState.Ready)?.phone?.apps?.firstOrNull { it.uid == uid }

    fun periodMs(): Long = (_state.value as? LoadState.Ready)?.phone?.periodMs ?: 0

    fun refresh() {
        if (loading?.isActive == true) return
        if (!repository.hasAccess()) {
            _state.value = LoadState.NeedsSetup
            return
        }
        // Keep showing the last result while a new one loads.
        if (_state.value !is LoadState.Ready) _state.value = LoadState.Loading
        loading = viewModelScope.launch {
            _state.value =
                try {
                    LoadState.Ready(repository.load())
                } catch (e: IOException) {
                    Logger.e(Logger.LOG_TAG_UI, "reading app activity failed: ${e.message}", e)
                    LoadState.Failed
                } catch (e: SecurityException) {
                    Logger.e(Logger.LOG_TAG_UI, "app activity access refused: ${e.message}", e)
                    LoadState.NeedsSetup
                }
        }
    }
}
