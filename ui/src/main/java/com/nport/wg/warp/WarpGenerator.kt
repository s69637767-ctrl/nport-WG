package com.nport.wg.warp

import com.nport.wg.models.WarpConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * WARP configuration generator
 * Generates WireGuard configurations from Cloudflare WARP
 */
class WarpGenerator {

    private val apiClient = WarpApiClient()
    private val keyGenerator = WarpKeyGenerator

    suspend fun generate(): Result<WarpConfig> = withContext(Dispatchers.IO) {
        try {
            val keyPair = keyGenerator.generateKeyPair()
            val accountResult = apiClient.registerDevice(keyPair)
            if (accountResult.isFailure) {
                return@withContext Result.failure(
                    accountResult.exceptionOrNull() ?: Exception("Failed to register device")
                )
            }
            val account = accountResult.getOrThrow()
            val configResult = apiClient.getConfig(account)
            if (configResult.isFailure) {
                return@withContext Result.failure(
                    configResult.exceptionOrNull() ?: Exception("Failed to get config")
                )
            }
            Result.success(configResult.getOrThrow())
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun validateConfig(config: WarpConfig): Boolean {
        return config.privateKey.isNotBlank() &&
            config.publicKey.isNotBlank() &&
            config.endpoint.isNotBlank() &&
            config.clientIp.isNotBlank() &&
            config.reserved.size == 3
    }
}
