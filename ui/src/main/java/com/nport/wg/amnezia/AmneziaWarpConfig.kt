package com.nport.wg.amnezia

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * AmneziaWG configuration model for WARP-compatible tunnels.
 *
 * Cloudflare WARP only understands standard WireGuard on the wire, so the handshake header
 * values (H1..H4) and paddings (S1..S4) must stay at their standard values. Only client-side
 * extras (junk packets and the first I1 packet) can be enabled safely.
 */
data class AmneziaWarpConfig(
    val privateKey: String,
    val publicKey: String,
    val endpoint: String,
    val clientIp: String,
    val clientIpV6: String = "",
    val Jc: Int = 3,
    val Jmin: Int = 50,
    val Jmax: Int = 1000,
    val S1: Int = 0,
    val S2: Int = 0,
    val H1: Long = 1,
    val H2: Long = 2,
    val H3: Long = 3,
    val H4: Long = 4,
    val I1: String = "",
    val I2: String = "",
    val I3: String = "",
    val I4: String = "",
    val I5: String = "",
    val reserved: List<Int> = emptyList(),
    val mtu: Int = 1280
) {

    fun toAmneziaConfig(): String {
        val addresses = if (clientIpV6.isNotEmpty()) "$clientIp/32, $clientIpV6/128" else "$clientIp/32"
        return buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = $privateKey")
            appendLine("Address = $addresses")
            appendLine("DNS = 1.1.1.1")
            appendLine("MTU = $mtu")
            appendLine("Jc = $Jc")
            appendLine("Jmin = $Jmin")
            appendLine("Jmax = $Jmax")
            appendLine("S1 = $S1")
            appendLine("S2 = $S2")
            appendLine("H1 = $H1")
            appendLine("H2 = $H2")
            appendLine("H3 = $H3")
            appendLine("H4 = $H4")
            if (I1.isNotEmpty())
                appendLine("I1 = $I1")
            if (I2.isNotEmpty())
                appendLine("I2 = $I2")
            if (I3.isNotEmpty())
                appendLine("I3 = $I3")
            if (I4.isNotEmpty())
                appendLine("I4 = $I4")
            if (I5.isNotEmpty())
                appendLine("I5 = $I5")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = $publicKey")
            appendLine("Endpoint = $endpoint")
            appendLine(if (clientIpV6.isNotEmpty()) "AllowedIPs = 0.0.0.0/0, ::/0" else "AllowedIPs = 0.0.0.0/0")
            appendLine("PersistentKeepalive = 25")
            if (reserved.isNotEmpty())
                appendLine("Reserved = ${reserved.joinToString(", ")}")
        }
    }
}

object AmneziaObfuscationPresets {
    // Fake packets mimicking other protocols, sent before every handshake attempt
    // so the flow does not start with a recognizable WireGuard packet.
    private const val NTP_MASK = "<b 0x23><r 47>"
    private const val STUN_MASK = "<b 0x000100002112a442><r 12>"
    private const val QUIC_MASK = "<b 0xc30000000108><r 40>"
    private const val TLS_MASK = "<b 0x1603010040><r 64>"

    val LOW = ObfuscationPreset(
        Jc = 1,
        Jmin = 10,
        Jmax = 100
    )

    val MEDIUM = ObfuscationPreset(
        Jc = 3,
        Jmin = 50,
        Jmax = 1000,
        I1 = dnsQueryMask(),
        I2 = NTP_MASK,
        I3 = STUN_MASK
    )

    val HIGH = ObfuscationPreset(
        Jc = 5,
        Jmin = 100,
        Jmax = 2000,
        I1 = dnsQueryMask(),
        I2 = NTP_MASK,
        I3 = STUN_MASK,
        I4 = QUIC_MASK,
        I5 = TLS_MASK
    )

    private fun dnsQueryMask(): String {
        val random = SecureRandom()
        val names = listOf("yandex.ru", "vk.com", "mail.ru", "ozon.ru", "wildberries.ru", "gosuslugi.ru", "avito.ru")
        val name = names[random.nextInt(names.size)]
        val out = ByteArrayOutputStream()
        out.write(
            ByteBuffer.allocate(12)
                .putShort(random.nextInt(0x10000).toShort())
                .putShort(0x0120)
                .putShort(1).putShort(0).putShort(0).putShort(1)
                .array()
        )
        for (label in name.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray())
        }
        out.write(0)
        val qtype = if (random.nextBoolean()) 1 else 65
        out.write(byteArrayOf(0, qtype.toByte(), 0, 1))
        out.write(byteArrayOf(0, 0, 41, 0x04, 0xD0.toByte(), 0, 0, 0, 0, 0, 0))
        return "<b 0x" + out.toByteArray().joinToString("") { "%02x".format(it) } + ">"
    }
}

enum class ObfuscationLevel {
    LOW, MEDIUM, HIGH
}

data class ObfuscationPreset(
    val Jc: Int,
    val Jmin: Int,
    val Jmax: Int,
    val S1: Int = 0,
    val S2: Int = 0,
    val H1: Long = 1,
    val H2: Long = 2,
    val H3: Long = 3,
    val H4: Long = 4,
    val I1: String = "",
    val I2: String = "",
    val I3: String = "",
    val I4: String = "",
    val I5: String = ""
)
