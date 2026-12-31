package com.threatlens.app.network

import java.net.URI

object UrlInputValidator {
    const val MAX_URL_LENGTH = 2048

    private val HOSTNAME_LABEL_RE = Regex("^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
    private val IPV4_RE = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

    /**
     * Client-side validation aligned with backend/main.py offline rules without
     * auto-prepending a scheme or performing DNS lookups.
     * Returns an error message if invalid, or null if valid.
     */
    fun validateSubmittedUrl(url: String): String? {
        if (url.isEmpty()) {
            return "Please enter a URL starting with http:// or https://."
        }
        if (url.length > MAX_URL_LENGTH) {
            return "URL must not exceed $MAX_URL_LENGTH characters."
        }
        if (url.any { it.isWhitespace() || it.code < 32 || it.code == 127 }) {
            return "URL must not contain whitespace or control characters."
        }
        val lower = url.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            return "Only full HTTP and HTTPS URLs are allowed."
        }

        val authority = extractAuthority(url)
        if (authority.isEmpty()) {
            return "Invalid URL: hostname is missing."
        }
        if ("\\" in authority) {
            return "Please enter a valid URL."
        }
        if ("@" in authority) {
            return "URLs containing username or password are not allowed."
        }

        validateAuthorityPort(authority)?.let { return it }

        val uri = try {
            URI(url)
        } catch (_: Exception) {
            return "Please enter a valid URL."
        }
        if (uri.rawUserInfo != null) {
            return "URLs containing username or password are not allowed."
        }
        val host = uri.host
        if (host.isNullOrBlank()) {
            return "Invalid URL: hostname is missing."
        }
        if (uri.port != -1 && uri.port !in 1..65535) {
            return "Invalid URL port."
        }
        return validateHostFormat(host)
    }

    /**
     * Validates and normalizes the configurable backend server base URL.
     * Returns Pair(normalizedUrl, errorMessage).
     */
    fun validateBaseUrl(rawBaseUrl: String): Pair<String?, String?> {
        val trimmed = rawBaseUrl.trim().trimEnd('/')
        if (trimmed.isEmpty()) {
            return null to "Backend server URL cannot be empty."
        }
        if (trimmed.any { it.isWhitespace() || it.code < 32 || it.code == 127 }) {
            return null to "Backend server URL must not contain whitespace."
        }
        val lower = trimmed.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            return null to "Backend server URL must start with http:// or https://."
        }
        val authority = extractAuthority(trimmed)
        if (authority.isEmpty()) {
            return null to "Backend server URL must include a hostname or IP address."
        }
        if ("\\" in authority) {
            return null to "Backend server URL is malformed."
        }
        if ("@" in authority) {
            return null to "Backend server URL must not contain credentials."
        }
        validateAuthorityPort(authority)?.let { return null to "Backend server port must be between 1 and 65535." }

        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null to "Backend server URL is malformed."
        }
        val host = uri.host
        if (host.isNullOrBlank()) {
            return null to "Backend server URL must include a hostname or IP address."
        }
        if (uri.port != -1 && uri.port !in 1..65535) {
            return null to "Backend server port must be between 1 and 65535."
        }
        validateHostFormat(host)?.let { return null to "Backend server URL is malformed." }
        if (!uri.rawPath.isNullOrEmpty()) {
            return null to "Backend server URL must not include a path."
        }
        if (uri.rawQuery != null) {
            return null to "Backend server URL must not include query parameters."
        }
        if (uri.rawFragment != null) {
            return null to "Backend server URL must not include a fragment."
        }
        return trimmed to null
    }

    private fun extractAuthority(url: String): String {
        val schemeEnd = url.indexOf("://")
        if (schemeEnd == -1) return ""
        val start = schemeEnd + 3
        val end = url.indexOfAny(charArrayOf('/', '?', '#'), startIndex = start)
        return if (end == -1) url.substring(start) else url.substring(start, end)
    }

    private fun validateAuthorityPort(authority: String): String? {
        val portStr = if (authority.startsWith("[")) {
            val closeBracket = authority.indexOf(']')
            if (closeBracket == -1) {
                return "Malformed URL: invalid IPv6 host."
            }
            val remainder = authority.substring(closeBracket + 1)
            if (remainder.isEmpty()) return null
            if (!remainder.startsWith(":")) {
                return "Please enter a valid URL."
            }
            remainder.substring(1)
        } else {
            val colonIndex = authority.indexOf(':')
            if (colonIndex == -1) return null
            if (authority.indexOf(':', colonIndex + 1) != -1) {
                return "Invalid URL port."
            }
            authority.substring(colonIndex + 1)
        }

        if (portStr.isEmpty() || portStr.any { it !in '0'..'9' }) {
            return "Invalid URL port."
        }
        val port = portStr.toIntOrNull() ?: return "Invalid URL port."
        if (port !in 1..65535) {
            return "Invalid URL port."
        }
        return null
    }

    private fun validateHostFormat(rawHost: String): String? {
        // Bracketed IPv6 literal already parsed by URI.
        if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
            return null
        }
        val ipv4Match = IPV4_RE.matchEntire(rawHost)
        if (ipv4Match != null) {
            val validOctets = ipv4Match.groupValues.drop(1).all { octet ->
                val value = octet.toIntOrNull()
                value != null && value in 0..255
            }
            return if (validOctets) null else "Invalid URL: hostname is malformed."
        }
        if (rawHost.length > 253 || rawHost.startsWith(".") || rawHost.endsWith(".")) {
            return "Invalid URL: hostname is malformed."
        }
        val labels = rawHost.split(".")
        if (labels.any { it.isEmpty() || !HOSTNAME_LABEL_RE.matches(it) }) {
            return "Invalid URL: hostname is malformed."
        }
        return null
    }
}
