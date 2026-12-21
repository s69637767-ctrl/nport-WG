package com.nport.wg.amnezia

import com.nport.wg.models.WarpConfig
import com.nport.wg.warp.WarpGenerator
/**
 * Copyright © 2026 n!port. All Rights Reserved.
 */

/**
 * Amnezia WARP configuration generator
 * Registers a device with Cloudflare WARP and adds AmneziaWG obfuscation parameters
 */
class AmneziaWarpGenerator(
    private val warpGenerator: WarpGenerator = WarpGenerator()
) {

    /**
     * Generate Amnezia WARP configuration with obfuscation
     */
    suspend fun generate(
        obfuscationPreset: ObfuscationPreset = AmneziaObfuscationPresets.MEDIUM
    ): Result<AmneziaWarpConfig> {
        return warpGenerator.generate().map { baseConfig ->
            toAmneziaConfig(baseConfig, obfuscationPreset)
        }
    }

    /**
     * Generate Amnezia WARP for specific location
     */
    suspend fun generateForLocation(
        location: AmneziaWarpLocation,
        obfuscationPreset: ObfuscationPreset = AmneziaObfuscationPresets.MEDIUM
    ): Result<AmneziaWarpConfig> {
        return generate(obfuscationPreset).map { baseConfig ->
            baseConfig.copy(
                endpoint = location.endpoint,
                location = location
            )
        }
    }

    private fun toAmneziaConfig(
        baseConfig: WarpConfig,
        obfuscationPreset: ObfuscationPreset
    ): AmneziaWarpConfig {
        return AmneziaWarpConfig(
            privateKey = baseConfig.privateKey,
            publicKey = baseConfig.publicKey,
            endpoint = baseConfig.endpoint,
            clientIp = baseConfig.clientIp,
            reserved = baseConfig.reserved,
            Jc = obfuscationPreset.Jc,
            Jmin = obfuscationPreset.Jmin,
            Jmax = obfuscationPreset.Jmax,
            S1 = obfuscationPreset.S1,
            S2 = obfuscationPreset.S2,
            H1 = obfuscationPreset.H1,
            H2 = obfuscationPreset.H2,
            H3 = obfuscationPreset.H3,
            H4 = obfuscationPreset.H4
        )
    }

    /**
     * Get available Amnezia WARP locations (hardcoded endpoints)
     */
    suspend fun getAvailableLocations(): Result<List<AmneziaWarpLocation>> {
        val locations = listOf(
            AmneziaWarpLocation("Netherlands", "Amsterdam", "NL", "162.159.192.0:2408"),
            AmneziaWarpLocation("Germany", "Frankfurt", "DE", "162.159.193.0:2408"),
            AmneziaWarpLocation("Finland", "Helsinki", "FI", "162.159.195.0:2408"),
            AmneziaWarpLocation("Russia", "Moscow", "RU", "162.159.200.0:2408"),
            AmneziaWarpLocation("Switzerland", "Zurich", "CH", "188.114.96.0:2408"),
            AmneziaWarpLocation("Ukraine", "Kyiv", "UA", "188.114.97.0:2408")
        )
        return Result.success(locations)
    }

    /**
     * Test if Amnezia WARP can bypass DPI
     */
    fun testObfuscation(config: AmneziaWarpConfig): ObfuscationTestResult {
        // Simple heuristic for DPI bypass capability
        val score = when {
            config.Jc >= 5 && config.Jmax >= 2000 -> ObfuscationLevel.HIGH
            config.Jc >= 3 && config.Jmax >= 1000 -> ObfuscationLevel.MEDIUM
            config.Jc >= 1 -> ObfuscationLevel.LOW
            else -> ObfuscationLevel.NONE
        }

        return ObfuscationTestResult(
            level = score,
            canBypassDPI = score != ObfuscationLevel.NONE,
            recommendation = when (score) {
                ObfuscationLevel.HIGH -> "Excellent obfuscation. Should bypass most DPI systems."
                ObfuscationLevel.MEDIUM -> "Good obfuscation. Should work in most regions."
                ObfuscationLevel.LOW -> "Basic obfuscation. May work in some regions."
                ObfuscationLevel.NONE -> "No obfuscation. Not recommended for restricted regions."
            }
        )
    }
}

enum class ObfuscationLevel {
    NONE, LOW, MEDIUM, HIGH
}

data class ObfuscationTestResult(
    val level: ObfuscationLevel,
    val canBypassDPI: Boolean,
    val recommendation: String
)
