package com.threatlens.app.intent

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import java.net.URI

/**
 * One incoming-link event produced by a share/open intent.
 *
 * [eventId] makes repeated shares of the *identical* URL observable: Compose
 * state uses structural equality, so re-assigning the same URL String would not
 * re-trigger routing. A monotonically increasing id guarantees every new intent
 * is routed exactly once.
 */
data class IncomingLinkRequest(
    val url: String,
    val eventId: Long,
)

/**
 * Framework-free helpers that turn a raw share/open-intent payload into a
 * sanitized URL for the existing ThreatLens analysis pipeline.
 *
 * Deliberately avoids `android.net.Uri` (same approach as [com.threatlens.app.network.UrlInputValidator])
 * so the extraction and privacy-stripping rules are directly unit-testable on the JVM.
 */
object IncomingLinkSanitizer {
    private val URL_REGEX = Regex("""https?://[^\s<>"]+""", RegexOption.IGNORE_CASE)

    /** Tracking/analytics query parameters removed before transmission. */
    private val TRACKING_PARAMS = setOf(
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "fbclid", "gclid", "igshid", "si", "ref",
    )

    /**
     * Extracts the first HTTP(S) URL from arbitrary shared text.
     * Returns null when no usable URL is present (malformed/missing links are
     * ignored safely). Trailing sentence punctuation is trimmed, e.g.
     * `"see https://a.example/x."` yields `"https://a.example/x"`.
     */
    fun extractHttpUrl(text: String?): String? {
        if (text.isNullOrBlank()) return null
        val match = URL_REGEX.find(text) ?: return null
        return match.value.trimEnd('.', ',', ')', ']', ';', '"', '\'')
    }

    /**
     * Strips tracking query parameters and the URL fragment (privacy sanitizer
     * contract) before the link enters the analysis pipeline.
     *
     * Malformed input is returned unchanged so routing never throws and never
     * fails open; the URL is still validated later by
     * [com.threatlens.app.network.UrlInputValidator] before analysis.
     */
    fun sanitizeIncomingUrl(url: String): String {
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            return url
        }
        if (uri.isOpaque) return url
        val scheme = uri.scheme ?: return url
        val authority = uri.rawAuthority ?: return url

        val rawQuery = uri.rawQuery
        val rawFragment = uri.rawFragment
        if ((rawQuery == null || rawQuery.isEmpty()) && rawFragment == null) {
            return url
        }

        val filteredQuery = stripTrackingParams(rawQuery)
        val builder = StringBuilder()
        builder.append(scheme).append("://").append(authority)
        builder.append(uri.rawPath.orEmpty())
        if (filteredQuery.isNotEmpty()) {
            builder.append('?').append(filteredQuery)
        }
        // The fragment is intentionally dropped.
        return builder.toString()
    }

    private fun stripTrackingParams(rawQuery: String?): String {
        if (rawQuery.isNullOrEmpty()) return ""
        return rawQuery.split('&')
            .filter { part ->
                val name = part.substringBefore('=')
                name.lowercase() !in TRACKING_PARAMS
            }
            .joinToString("&")
    }
}

/**
 * Explicit, loop-free browser handoff.
 *
 * ThreatLens also declares an http/https `ACTION_VIEW` filter, so a bare
 * `startActivity` would offer ThreatLens in the chooser and could re-route the
 * link back into itself. This picks an installed browser package other than
 * ThreatLens itself, and returns false (without throwing) when no browser exists.
 */
object BrowserHandoff {
    fun openUrl(context: Context, url: String): Boolean {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        val ownPackage = context.packageName
        val browser = context.packageManager
            .queryIntentActivities(intent, 0)
            .firstOrNull { it.activityInfo.packageName != ownPackage }
            ?: return false

        intent.setPackage(browser.activityInfo.packageName)
        return try {
            context.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
