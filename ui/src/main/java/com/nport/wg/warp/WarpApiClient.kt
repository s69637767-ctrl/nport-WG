package com.nport.wg.warp

import android.util.Base64
import android.util.Log
import com.nport.wg.models.WarpAccount
import com.nport.wg.models.WarpConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

/**
 * Cloudflare WARP API client
 * Based on the registration flow of the official client (as used by wgcf and ByeByeRKN).
 */
class WarpApiClient {

    companion object {
        private const val TAG = "WarpApiClient"
        private const val API_VERSION = "v0i1909051800"
        private const val USER_AGENT = "CloudflareWarp/1.0"
        private const val CONNECT_TIMEOUT = 15000
        private const val READ_TIMEOUT = 15000

        private val API_HOSTS = listOf(
            "zero-trust-client.cloudflareclient.com",
            "api.cloudflareclient.com"
        )

        private val WARP_ENDPOINTS = listOf(
            "162.159.192.1:2408",
            "162.159.193.1:2408",
            "162.159.195.1:2408",
            "162.159.200.1:2408",
            "188.114.96.1:2408",
            "188.114.97.1:2408"
        )
    }

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(CONNECT_TIMEOUT.toLong(), TimeUnit.MILLISECONDS)
        .readTimeout(READ_TIMEOUT.toLong(), TimeUnit.MILLISECONDS)
        .callTimeout((CONNECT_TIMEOUT + READ_TIMEOUT).toLong(), TimeUnit.MILLISECONDS)
        .build()

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    /**
     * Register a new WARP device
     */
    suspend fun registerDevice(keyPair: WarpKeyGenerator.KeyPair): Result<WarpAccount> = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Registering WARP device")
            val body = JSONObject().apply {
                put("install_id", "")
                put("tos", currentTimestamp())
                put("key", keyPair.publicKey)
                put("fcm_token", "")
                put("type", "ios")
                put("locale", "en_US")
            }
            val json = requestWithFallback("POST", "reg", body, null)
            val registration = unwrap(json)
            val id = registration.optString("id")
            val token = registration.optString("token").ifEmpty { registration.optString("auth_key") }
            if (id.isEmpty() || token.isEmpty()) {
                return@withContext Result.failure(IOException("Incomplete WARP registration response"))
            }
            Result.success(
                WarpAccount(
                    id = id,
                    token = token,
                    publicKey = keyPair.publicKey,
                    privateKey = keyPair.privateKey
                )
            )
        } catch (e: Exception) {
            Log.e(TAG, "Registration error", e)
            Result.failure(e)
        }
    }

    /**
     * Enable WARP for the registered device and fetch its WireGuard configuration
     */
    suspend fun getConfig(account: WarpAccount): Result<WarpConfig> = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Fetching WARP configuration")
            var response = requestWithFallback(
                "PATCH", "reg/${account.id}",
                JSONObject().put("warp_enabled", true), account.token
            )
            var result = unwrap(response)
            var configJson = result.optJSONObject("config")
            if (configJson == null || configJson.optJSONArray("peers")?.length()?.let { it > 0 } != true) {
                response = requestWithFallback("GET", "reg/${account.id}", null, account.token)
                result = unwrap(response)
                configJson = result.optJSONObject("config")
            }
            if (configJson == null) {
                return@withContext Result.failure(IOException("WARP response has no configuration"))
            }
            val peer = configJson.optJSONArray("peers")?.optJSONObject(0)
                ?: return@withContext Result.failure(IOException("WARP configuration has no peers"))
            val publicKey = peer.optString("public_key")
            if (publicKey.isEmpty()) {
                return@withContext Result.failure(IOException("WARP peer has no public key"))
            }
            val addresses = extractAddresses(configJson)
            val v4 = addresses.first
            if (v4.isEmpty()) {
                return@withContext Result.failure(IOException("WARP configuration has no IPv4 address"))
            }
            val reserved = extractReserved(configJson)
            if (reserved.size != 3) {
                return@withContext Result.failure(IOException("WARP configuration has no reserved client id"))
            }
            val config = WarpConfig(
                privateKey = account.privateKey,
                publicKey = publicKey,
                endpoint = extractEndpoint(peer),
                clientIp = v4,
                clientIpV6 = addresses.second,
                reserved = reserved
            )
            Result.success(config)
        } catch (e: Exception) {
            Log.e(TAG, "Get config error", e)
            Result.failure(e)
        }
    }

    private fun requestWithFallback(
        method: String,
        path: String,
        body: JSONObject?,
        token: String?
    ): JSONObject {
        var lastError: IOException? = null
        for (host in API_HOSTS) {
            try {
                return request("https://$host/$API_VERSION/$path", method, body, token)
            } catch (e: IOException) {
                Log.w(TAG, "Request via $host failed: ${e.message}")
                lastError = e
            }
        }
        throw lastError ?: IOException("No WARP API hosts available")
    }

    private fun request(url: String, method: String, body: JSONObject?, token: String?): JSONObject {
        val requestBuilder = Request.Builder()
            .url(url)
            .header("User-Agent", USER_AGENT)
            .header("Accept", "application/json")
        if (token != null) {
            requestBuilder.header("Authorization", "Bearer $token")
        }
        val requestBody = body?.toString()?.toRequestBody(jsonMediaType)
        requestBuilder.method(method, requestBody)
        httpClient.newCall(requestBuilder.build()).execute().use { response ->
            val text = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                val apiMessage = runCatching {
                    JSONObject(text).optJSONArray("errors")?.optJSONObject(0)?.optString("message")
                }.getOrNull()
                throw IOException("HTTP ${response.code}: ${apiMessage?.takeIf { it.isNotEmpty() } ?: text.take(200)}")
            }
            return JSONObject(text)
        }
    }

    private fun unwrap(json: JSONObject): JSONObject {
        return json.optJSONObject("result") ?: json
    }

    private fun extractAddresses(configJson: JSONObject): Pair<String, String> {
        val iface = configJson.optJSONObject("interface") ?: return "" to ""
        val addresses = iface.opt("addresses")
        var v4 = ""
        var v6 = ""
        when (addresses) {
            is JSONObject -> {
                v4 = addresses.optString("v4")
                v6 = addresses.optString("v6")
            }
            is JSONArray -> {
                for (i in 0 until addresses.length()) {
                    val value = addresses.optString(i)
                    if (value.contains(':')) v6 = value else v4 = value
                }
            }
            is String -> {
                for (part in addresses.split(',', ' ')) {
                    val value = part.trim()
                    if (value.isEmpty()) continue
                    if (value.contains(':')) v6 = value else v4 = value
                }
            }
        }
        return stripPrefix(v4) to stripPrefix(v6)
    }

    private fun stripPrefix(address: String): String = address.substringBefore('/').trim()

    private fun extractEndpoint(peer: JSONObject): String {
        val endpoint = peer.optJSONObject("endpoint")
        if (endpoint != null) {
            val ports = endpoint.optJSONArray("ports")
            val defaultPort = if (ports != null && ports.length() > 0) ports.optInt(0, 2408) else 2408
            val v4 = endpoint.optString("v4")
            if (v4.isNotEmpty()) {
                val host = v4.substringBeforeLast(':', v4)
                val port = v4.substringAfterLast(':', "").toIntOrNull()
                val usePort = if (port != null && port > 0) port else defaultPort
                if (host.isNotEmpty()) return "$host:$usePort"
            }
            val host = endpoint.optString("host")
            if (host.isNotEmpty()) return host
        }
        return WARP_ENDPOINTS.random()
    }

    private fun extractReserved(configJson: JSONObject): List<Int> {
        return try {
            val clientId = configJson.optString("client_id")
            if (clientId.isEmpty()) return emptyList()
            val bytes = Base64.decode(clientId, Base64.DEFAULT)
            if (bytes.size < 3) return emptyList()
            listOf(
                bytes[0].toInt() and 0xFF,
                bytes[1].toInt() and 0xFF,
                bytes[2].toInt() and 0xFF
            )
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun currentTimestamp(): String {
        val format = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        format.timeZone = TimeZone.getTimeZone("UTC")
        return format.format(Date())
    }
}
