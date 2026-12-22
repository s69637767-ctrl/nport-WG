package com.nport.wg.amnezia

import com.nport.wg.models.WarpConfig
import com.nport.wg.warp.WarpGenerator
/**
 * Copyright © 2026 n!port. All Rights Reserved.
 */

/**
 * AmneziaWG configuration generator for Cloudflare WARP
 * Registers a device with Cloudflare WARP and adds WARP-compatible AmneziaWG parameters
 */
class AmneziaWarpGenerator(
    private val warpGenerator: WarpGenerator = WarpGenerator()
) {

    suspend fun generate(
        obfuscationPreset: ObfuscationPreset = AmneziaObfuscationPresets.MEDIUM
    ): Result<AmneziaWarpConfig> {
        return warpGenerator.generate().map { baseConfig ->
            toAmneziaConfig(baseConfig, obfuscationPreset)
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
            clientIpV6 = baseConfig.clientIpV6,
            reserved = baseConfig.reserved,
            Jc = obfuscationPreset.Jc,
            Jmin = obfuscationPreset.Jmin,
            Jmax = obfuscationPreset.Jmax,
            S1 = obfuscationPreset.S1,
            S2 = obfuscationPreset.S2,
            H1 = obfuscationPreset.H1,
            H2 = obfuscationPreset.H2,
            H3 = obfuscationPreset.H3,
            H4 = obfuscationPreset.H4,
            I1 = obfuscationPreset.I1,
            I2 = obfuscationPreset.I2,
            I3 = obfuscationPreset.I3,
            I4 = obfuscationPreset.I4,
            I5 = obfuscationPreset.I5,
            mtu = baseConfig.mtu
        )
    }
}
