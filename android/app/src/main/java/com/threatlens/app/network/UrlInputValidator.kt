package com.threatlens.app.network

import java.net.URI

object UrlInputValidator {
    const val MAX_URL_LENGTH = 2048

    /**
     * Light client-side validation matching backend rules without auto-prepending a scheme.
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
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            return "Please enter a valid URL."
        }
        if (uri.host.isNullOrBlank()) {
            return "Invalid URL: hostname is missing."
        }
        if (uri.rawUserInfo != null) {
            return "URLs containing username or password are not allowed."
        }
        if (uri.port != -1 && uri.port !in 1..65535) {
            return "Invalid URL port."
        }
        return null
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
        val lower = trimmed.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            return null to "Backend server URL must start with http:// or https://."
        }
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null to "Backend server URL is malformed."
        }
        if (uri.host.isNullOrBlank()) {
            return null to "Backend server URL must include a hostname or IP address."
        }
        if (uri.port != -1 && uri.port !in 1..65535) {
            return null to "Backend server port must be between 1 and 65535."
        }
        return trimmed to null
    }
}
