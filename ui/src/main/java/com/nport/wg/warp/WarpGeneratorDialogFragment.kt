package com.nport.wg.warp

import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.widget.Toast
import androidx.fragment.app.DialogFragment
import androidx.fragment.app.viewModels
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.wireguard.android.R
import com.wireguard.android.databinding.WarpGeneratorDialogBinding
import com.wireguard.android.fragment.ConfigNamingDialogFragment
import com.nport.wg.amnezia.ObfuscationLevel
import kotlinx.coroutines.launch

class WarpGeneratorDialogFragment : DialogFragment() {

    private var _binding: WarpGeneratorDialogBinding? = null
    private val binding get() = _binding!!

    private val viewModel: WarpGeneratorViewModel by viewModels()

    override fun onCreateDialog(savedInstanceState: Bundle?): Dialog {
        _binding = WarpGeneratorDialogBinding.inflate(LayoutInflater.from(requireContext()))

        setupTransportRadioGroup()
        setupObfuscationRadioGroup()
        setupGenerateButton()
        observeState()

        return MaterialAlertDialogBuilder(requireContext())
            .setView(binding.root)
            .create()
    }

    private fun setupTransportRadioGroup() {
        binding.transportGroup.setOnCheckedChangeListener { _, checkedId ->
            val transport = when (checkedId) {
                R.id.transportMasque -> WarpTransport.MASQUE_QUIC
                R.id.transportMasqueH2 -> WarpTransport.MASQUE_H2
                else -> WarpTransport.WIREGUARD
            }
            viewModel.setTransport(transport)
            val showObfuscation = transport == WarpTransport.WIREGUARD
            val visibility = if (showObfuscation) View.VISIBLE else View.GONE
            binding.obfuscationLabel.visibility = visibility
            binding.obfuscationGroup.visibility = visibility
        }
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

    private fun setupGenerateButton() {
        binding.generateButton.setOnClickListener {
            viewModel.generateConfig()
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
                        binding.statusText.text = getString(R.string.amnezia_warp_generating)
                        binding.generateButton.isEnabled = false
                    }
                    is WarpUiState.SuccessMasque -> {
                        binding.progressBar.visibility = View.GONE
                        binding.statusText.visibility = View.GONE
                        binding.generateButton.isEnabled = true

                        val configText = state.configText
                        copyToClipboard(configText)
                        showSuccessDialog(configText)
                    }
                    is WarpUiState.Success -> {
                        binding.progressBar.visibility = View.GONE
                        binding.statusText.visibility = View.GONE
                        binding.generateButton.isEnabled = true

                        val config = state.config.toAmneziaConfig()
                        copyToClipboard(config)
                        showSuccessDialog(config)
                    }
                    is WarpUiState.Error -> {
                        binding.progressBar.visibility = View.GONE
                        binding.statusText.visibility = View.GONE
                        binding.generateButton.isEnabled = true
                        Toast.makeText(
                            requireContext(),
                            getString(R.string.amnezia_warp_error, state.message),
                            Toast.LENGTH_LONG
                        ).show()
                    }
                }
            }
        }
    }

    private fun copyToClipboard(text: String) {
        val clipboard = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("WARP config", text)
        clipboard.setPrimaryClip(clip)
    }

    private fun showSuccessDialog(config: String) {
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.amnezia_warp_success)
            .setMessage(R.string.warp_generated_message)
            .setPositiveButton(R.string.create_tunnel) { _, _ ->
                val fragmentManager = parentFragmentManager
                dismiss()
                ConfigNamingDialogFragment.newInstance(config, R.string.create_tunnel)
                    .show(fragmentManager, null)
            }
            .setNeutralButton(R.string.copy_config) { _, _ ->
                copyToClipboard(config)
                Toast.makeText(requireContext(), R.string.warp_copied_to_clipboard, Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
