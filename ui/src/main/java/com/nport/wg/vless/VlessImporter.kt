package com.nport.wg.vless

import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.URL

/**
 * VLESS configuration importer
 * Supports importing from:
 * - vless:// URI
 * - QR code
 * - Subscription URL
 * - JSON config
 */
class VlessImporter {

    /**
     * Import VLESS configuration from URI
     */
    fun fromUri(uri: String): Result<VlessConfig> {
        return try {
            val config = VlessConfig.fromUri(uri)
            if (config != null) {
                Result.success(config)
            } else {
                Result.failure(Exception("Invalid VLESS URI format"))
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Import VLESS from subscription URL
     * Returns list of VLESS configurations
     */
    suspend fun fromSubscription(subscriptionUrl: String): Result<List<VlessConfig>> = withContext(Dispatchers.IO) {
        return@withContext try {
            val url = URL(subscriptionUrl)
            if (!url.protocol.equals("https", ignoreCase = true)) {
                return@withContext Result.failure(Exception("Subscription URL must use HTTPS"))
            }
            val connection = url.openConnection().apply {
                connectTimeout = 15000
                readTimeout = 15000
            }
            val content = connection.getInputStream().bufferedReader().use { reader ->
                val builder = StringBuilder()
                val buffer = CharArray(8192)
                var total = 0
                while (true) {
                    val read = reader.read(buffer)
                    if (read < 0) break
                    total += read
                    if (total > MAX_SUBSCRIPTION_SIZE) throw IOException("Subscription is too large")
                    builder.append(buffer, 0, read)
                }
                builder.toString()
            }
            
            // Try to parse as base64 encoded list
            val configs = try {
                val decoded = String(Base64.decode(content.trim(), Base64.DEFAULT))
                decoded.lines()
                    .filter { it.startsWith("vless://") }
                    .mapNotNull { VlessConfig.fromUri(it) }
            } catch (e: Exception) {
                // Try to parse as plain text list
                content.lines()
                    .filter { it.startsWith("vless://") }
                    .mapNotNull { VlessConfig.fromUri(it) }
            }
            
            if (configs.isNotEmpty()) {
                Result.success(configs)
            } else {
                Result.failure(Exception("No valid VLESS configurations found"))
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Import VLESS from QR code content
     */
    fun fromQrCode(qrContent: String): Result<VlessConfig> {
        return fromUri(qrContent)
    }

    /**
     * Import VLESS from JSON
     */
    fun fromJson(json: String): Result<VlessConfig> {
        return try {
            val obj = JSONObject(json)
            
            val config = VlessConfig(
                uuid = obj.getString("uuid"),
                server = obj.getString("server"),
                port = obj.getInt("port"),
                encryption = obj.optString("encryption", "none"),
                flow = obj.optString("flow", ""),
                security = obj.optString("security", "reality"),
                type = obj.optString("type", "tcp"),
                headerType = obj.optString("headerType", ""),
                host = obj.optString("host", ""),
                path = obj.optString("path", ""),
                sni = obj.optString("sni", ""),
                fingerprint = obj.optString("fingerprint", "chrome"),
                publicKey = obj.optString("publicKey", ""),
                shortId = obj.optString("shortId", ""),
                spiderX = obj.optString("spiderX", ""),
                name = obj.optString("name", "")
            )
            
            Result.success(config)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Validate VLESS configuration
     */
    fun validate(config: VlessConfig): ValidationResult {
        val errors = mutableListOf<String>()
        
        // Validate UUID
        if (config.uuid.isEmpty()) {
            errors.add("UUID is required")
        } else if (!isValidUuid(config.uuid)) {
            errors.add("Invalid UUID format")
        }
        
        // Validate server
        if (config.server.isEmpty()) {
            errors.add("Server address is required")
        }
        
        // Validate port
        if (config.port < 1 || config.port > 65535) {
            errors.add("Port must be between 1 and 65535")
        }
        
        // Validate Reality parameters
        if (config.security == "reality") {
            if (config.publicKey.isEmpty()) {
                errors.add("Public key is required for Reality")
            }
        }
        
        return ValidationResult(
            isValid = errors.isEmpty(),
            errors = errors
        )
    }

    private fun isValidUuid(uuid: String): Boolean {
        val uuidRegex = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", RegexOption.IGNORE_CASE)
        return uuidRegex.matches(uuid)
    }

    companion object {
        private const val MAX_SUBSCRIPTION_SIZE = 1024 * 1024
    }
}

data class ValidationResult(
    val isValid: Boolean,
    val errors: List<String>
)
