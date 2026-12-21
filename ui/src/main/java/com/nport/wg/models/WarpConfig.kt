package com.nport.wg.models

/**
 * Data model for Cloudflare WARP configuration
 */
data class WarpConfig(
    val privateKey: String,
    val publicKey: String,
    val endpoint: String,
    val clientIp: String,
    val clientIpV6: String = "",
    val reserved: List<Int>,
    val mtu: Int = 1280
)

/**
 * WARP account registration data
 */
data class WarpAccount(
    val id: String,
    val token: String,
    val publicKey: String,
    val privateKey: String,
    val createdAt: Long = System.currentTimeMillis()
)
