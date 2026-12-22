package com.nport.wg.warp

import android.util.Base64
import com.wireguard.android.Application.Companion.getBackend
import com.wireguard.android.backend.GoBackend
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException

/**
 * Generates a ready-to-import WARP MASQUE tunnel config.
 *
 * MASQUE tunnels WARP over Connect-IP (RFC 9484) inside QUIC on UDP/443, which
 * looks like ordinary HTTP/3 traffic and therefore passes networks that block
 * WireGuard. The heavy lifting (registration, enrollment and the tunnel
 * itself) lives in the Go layer; this class only turns its JSON config into
 * the WireGuard-style text the app stores and parses.
 */
object MasqueGenerator {

    suspend fun generateConfigText(useH2: Boolean = false): Result<String> = withContext(Dispatchers.IO) {
        try {
            // Touching the backend guarantees the native library is loaded
            // before the static native call below.
            getBackend()

            val raw = GoBackend.masqueRegister()
                ?: return@withContext Result.failure(IOException("WARP MASQUE registration failed (no response)"))
            if (raw.startsWith("error:")) {
                return@withContext Result.failure(
                    IOException(raw.removePrefix("error: ").trim()))
            }
            val json = raw
            val obj = JSONObject(json)
            val ipv4 = obj.optString("ipv4")
            if (ipv4.isEmpty())
                return@withContext Result.failure(IOException("MASQUE registration returned no IPv4 address"))
            val ipv6 = obj.optString("ipv6")

            val cfg = JSONObject(json)
            cfg.put("transport", if (useH2) "h2" else "quic")

            val keys = WarpKeyGenerator.generateKeyPair()
            val addresses = if (ipv6.isNotEmpty()) "$ipv4/32, $ipv6/128" else "$ipv4/32"
            val masque = Base64.encodeToString(cfg.toString().toByteArray(), Base64.NO_WRAP)

            val text = buildString {
                appendLine("[Interface]")
                appendLine("PrivateKey = ${keys.privateKey}")
                appendLine("Address = $addresses")
                appendLine("DNS = 1.1.1.1")
                appendLine("MTU = 1280")
                appendLine("Masque = $masque")
                appendLine()
                appendLine("[Peer]")
                appendLine("PublicKey = ${keys.publicKey}")
                // Placeholder endpoint: MASQUE mode never talks to it, but the
                // config parser requires a well-formed peer.
                appendLine("Endpoint = 1.1.1.1:1")
                appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
                appendLine("PersistentKeepalive = 25")
            }
            Result.success(text)
        } catch (e: Throwable) {
            Result.failure(e)
        }
    }
}
