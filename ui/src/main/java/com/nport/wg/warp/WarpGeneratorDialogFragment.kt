package com.nport.wg.warp

import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.DialogFragment
import androidx.fragment.app.viewModels
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.wireguard.android.R
import com.wireguard.android.databinding.WarpGeneratorDialogBinding
import com.nport.wg.amnezia.AmneziaWarpLocation
import com.nport.wg.amnezia.ObfuscationLevel
import kotlinx.coroutines.launch

class WarpGeneratorDialogFragment : DialogFragment() {

    private var _binding: WarpGeneratorDialogBinding? = null
    private val binding get() = _binding!!
    
    private val viewModel: WarpGeneratorViewModel by viewModels()
    private var selectedLocation: AmneziaWarpLocation? = null

    override fun onCreateDialog(savedInstanceState: Bundle?): Dialog {
        _binding = WarpGeneratorDialogBinding.inflate(LayoutInflater.from(requireContext()))
        
        setupObfuscationRadioGroup()
        setupLocationSpinner()
        setupGenerateButton()
        observeState()
        
        return MaterialAlertDialogBuilder(requireContext())
            .setView(binding.root)
            .create()
    }

    private fun setupObfuscationRadioGroup() {
        binding.obfuscationGroup.setOnCheckedChangeListener { _, checkedId ->
            val level = when (checkedId) {
                R.id.obfuscationLow -> ObfuscationLevel.LOW
                R.id.obfuscationMedium -> ObfuscationLevel.MEDIUM
                R.id.obfuscationHigh -> ObfuscationLevel.HIGH
                else -> ObfuscationLevel.MEDIUM
            }
            viewModel.setObfuscationLevel(level)
        }
    }

    private fun setupLocationSpinner() {
        lifecycleScope.launch {
            viewModel.locations.collect { locations ->
                if (locations.isNotEmpty()) {
                    val adapter = ArrayAdapter(
                        requireContext(),
                        android.R.layout.simple_spinner_item,
                        listOf("Auto (Nearest)") + locations.map { "${it.country} - ${it.city}" }
                    )
                    adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
                    binding.locationSpinner.adapter = adapter
                }
            }
        }
    }

    private fun setupGenerateButton() {
        binding.generateButton.setOnClickListener {
            val position = binding.locationSpinner.selectedItemPosition
            selectedLocation = if (position == 0) null else {
                viewModel.locations.value.getOrNull(position - 1)
            }
            viewModel.generateConfig(selectedLocation)
        }
    }

    private fun observeState() {
        lifecycleScope.launch {
            viewModel.uiState.collect { state ->
                when (state) {
                    is WarpUiState.Idle -> {
                        binding.progressBar.visibility = View.GONE
                        binding.statusText.visibility = View.GONE
                        binding.generateButton.isEnabled = true
                    }
                    is WarpUiState.Loading -> {
                        binding.progressBar.visibility = View.VISIBLE
                        binding.statusText.visibility = View.VISIBLE
                        binding.statusText.text = "Generating Amnezia WARP configuration..."
                        binding.generateButton.isEnabled = false
                    }
                    is WarpUiState.Success -> {
                        binding.progressBar.visibility = View.GONE
                        binding.generateButton.isEnabled = true
                        
                        val config = state.config.toAmneziaConfig()
                        copyToClipboard(config)
                        
                        showSuccessDialog(
                            config = config,
                            obfuscationLevel = state.obfuscationTest.level,
                            canBypassDPI = state.obfuscationTest.canBypassDPI,
                            recommendation = state.obfuscationTest.recommendation
                        )
                    }
                    is WarpUiState.Error -> {
                        binding.progressBar.visibility = View.GONE
                        binding.statusText.visibility = View.GONE
                        binding.generateButton.isEnabled = true
                        Toast.makeText(requireContext(), state.message, Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
    }

    private fun copyToClipboard(text: String) {
        val clipboard = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Amnezia WARP Config", text)
        clipboard.setPrimaryClip(clip)
    }

    private fun showSuccessDialog(
        config: String,
        obfuscationLevel: ObfuscationLevel,
        canBypassDPI: Boolean,
        recommendation: String
    ) {
        val levelEmoji = when (obfuscationLevel) {
            ObfuscationLevel.HIGH -> "🟢"
            ObfuscationLevel.MEDIUM -> "🟡"
            ObfuscationLevel.LOW -> "🟠"
            ObfuscationLevel.NONE -> "🔴"
        }
        
        val message = """
            $levelEmoji Obfuscation: ${obfuscationLevel.name}
            
            DPI Bypass: ${if (canBypassDPI) "✅ Yes" else "❌ No"}
            
            $recommendation

            Configuration copied to clipboard.
            Use "Import Tunnel from Clipboard" to create a tunnel.
        """.trimIndent()

        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Amnezia WARP Generated")
            .setMessage(message)
            .setPositiveButton("OK") { dialog, _ ->
                dialog.dismiss()
            }
            .setNeutralButton("Copy Again") { _, _ ->
                copyToClipboard(config)
                Toast.makeText(requireContext(), "Copied to clipboard", Toast.LENGTH_SHORT).show()
            }
            .show()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
