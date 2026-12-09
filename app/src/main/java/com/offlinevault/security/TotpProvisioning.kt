package com.offlinevault.security

import java.net.URI
import java.net.URLDecoder

/** A transient, validated QR proposal. Debug output deliberately omits all input and metadata. */
internal class TotpProvisioning private constructor(
    val issuer: String?,
    val account: String,
    val config: TotpConfig,
    val fieldValue: String
) {
    fun conflictsWith(fieldValue: String): Boolean {
        val existingConfig = try {
            Totp.parse(fieldValue)
        } catch (_: IllegalArgumentException) {
            return false
        } catch (_: IllegalStateException) {
            return false
        }
        if (existingConfig.secret.trimEnd('=') == config.secret.trimEnd('=')) return true
        val existing = try {
            parse(fieldValue)
        } catch (_: IllegalArgumentException) {
            return false // A bare Base32 value has no account identity.
        }
        return existing.issuer.equals(issuer, ignoreCase = true) &&
            existing.account.equals(account, ignoreCase = true)
    }

    companion object {
        fun parse(value: String): TotpProvisioning = try {
            require(value.length in 1..2048)
            val input = value.trim()
            val uri = URI(input)
            require(uri.scheme.equals("otpauth", true) && uri.host.equals("totp", true))
            val config = Totp.parse(input) // One source of truth for digits, period, and seed policy.
            val label = checkNotNull(uri.path).removePrefix("/")
            val separator = label.indexOf(':')
            val labelIssuer = if (separator >= 0) cleanLabel(label.substring(0, separator)) else null
            val account = cleanLabel(label.substring(separator + 1))
            val queryIssuer = uri.rawQuery.orEmpty().split('&').firstNotNullOfOrNull { raw ->
                val query = raw.split('=', limit = 2)
                if (query.size == 2 && URLDecoder.decode(query[0], "UTF-8") == "issuer") {
                    cleanLabel(URLDecoder.decode(query[1], "UTF-8"))
                } else null
            }
            require(labelIssuer == null || queryIssuer == null || labelIssuer == queryIssuer)
            val issuer = labelIssuer ?: queryIssuer
            val seed = config.secret.trimEnd('=')
            require(issuer?.contains(seed, ignoreCase = true) != true && !account.contains(seed, ignoreCase = true))
            // Keep precisely the configuration used for codes, not unrelated QR parameters.
            val path = "/" + (issuer?.let { "$it:" }.orEmpty()) + account
            val query = "secret=${config.secret}&algorithm=${config.algorithm}&digits=${config.digits}&period=${config.period}"
            val canonical = URI("otpauth", "totp", path, query, null).toASCIIString()
            require(canonical.length <= 2048)
            TotpProvisioning(issuer, account, config, canonical)
        } catch (_: Exception) {
            // Invalid URI exceptions may include the raw QR, including the seed. Never chain them.
            throw IllegalArgumentException("Invalid TOTP provisioning data")
        }

        private fun cleanLabel(value: String): String {
            val label = value.trim()
            require(label.length in 1..254 && label.none {
                it == '/' || it == ':' || it == '\uFFFD' || it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt()
            })
            return label
        }
    }
}
