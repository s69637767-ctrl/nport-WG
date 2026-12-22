package com.nport.wg.warp

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.nport.wg.amnezia.AmneziaObfuscationPresets
import com.nport.wg.amnezia.AmneziaWarpConfig
import com.nport.wg.amnezia.AmneziaWarpGenerator
import com.nport.wg.amnezia.ObfuscationLevel
import com.nport.wg.amnezia.ObfuscationPreset
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * ViewModel for Amnezia WARP configuration generation
 */
class WarpGeneratorViewModel : ViewModel() {

    private val amneziaGenerator = AmneziaWarpGenerator()

    private val _uiState = MutableStateFlow<WarpUiState>(WarpUiState.Idle)
    val uiState: StateFlow<WarpUiState> = _uiState.asStateFlow()

    private val _selectedObfuscationLevel = MutableStateFlow(ObfuscationLevel.MEDIUM)
    val selectedObfuscationLevel: StateFlow<ObfuscationLevel> = _selectedObfuscationLevel.asStateFlow()

    private val _selectedTransport = MutableStateFlow(WarpTransport.WIREGUARD)
    val selectedTransport: StateFlow<WarpTransport> = _selectedTransport.asStateFlow()

    fun setTransport(transport: WarpTransport) {
        _selectedTransport.value = transport
    }

    fun setObfuscationLevel(level: ObfuscationLevel) {
        _selectedObfuscationLevel.value = level
    }

    fun generateConfig() {
        viewModelScope.launch {
            _uiState.value = WarpUiState.Loading
            if (_selectedTransport.value != WarpTransport.WIREGUARD) {
                val useH2 = _selectedTransport.value == WarpTransport.MASQUE_H2
                MasqueGenerator.generateConfigText(useH2)
                    .onSuccess { configText -> _uiState.value = WarpUiState.SuccessMasque(configText) }
                    .onFailure { error ->
                        _uiState.value = WarpUiState.Error(error.message ?: "Failed to register MASQUE")
                    }
                return@launch
            }
            val preset: ObfuscationPreset = when (_selectedObfuscationLevel.value) {
                ObfuscationLevel.LOW -> AmneziaObfuscationPresets.LOW
                ObfuscationLevel.MEDIUM -> AmneziaObfuscationPresets.MEDIUM
                ObfuscationLevel.HIGH -> AmneziaObfuscationPresets.HIGH
            }
            amneziaGenerator.generate(preset)
                .onSuccess { config -> _uiState.value = WarpUiState.Success(config) }
                .onFailure { error ->
                    _uiState.value = WarpUiState.Error(error.message ?: "Failed to generate config")
                }
        }
    }

    fun reset() {
        _uiState.value = WarpUiState.Idle
    }
}

enum class WarpTransport { WIREGUARD, MASQUE_QUIC, MASQUE_H2 }

sealed class WarpUiState {
    object Idle : WarpUiState()
    object Loading : WarpUiState()
    data class Success(val config: AmneziaWarpConfig) : WarpUiState()
    data class SuccessMasque(val configText: String) : WarpUiState()
    data class Error(val message: String) : WarpUiState()
}
