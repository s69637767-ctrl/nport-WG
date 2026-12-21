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

    fun setObfuscationLevel(level: ObfuscationLevel) {
        _selectedObfuscationLevel.value = level
    }

    fun generateConfig() {
        viewModelScope.launch {
            _uiState.value = WarpUiState.Loading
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

sealed class WarpUiState {
    object Idle : WarpUiState()
    object Loading : WarpUiState()
    data class Success(val config: AmneziaWarpConfig) : WarpUiState()
    data class Error(val message: String) : WarpUiState()
}
