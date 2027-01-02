package com.threatlens.app

import com.threatlens.app.intent.IncomingLinkRequest
import com.threatlens.app.intent.IncomingLinkSanitizer
import com.threatlens.app.network.UrlInputValidator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Targeted tests for the incoming-link routing path: URL extraction from
 * share/open-intent payloads, privacy sanitization (tracking params + fragment),
 * and the handoff contract into the existing analysis validation pipeline.
 */
class IncomingLinkRoutingTest {

    // ---------------------------------------------------------------
    // URL extraction (WhatsApp / Gmail share + ACTION_VIEW payloads)
    // ---------------------------------------------------------------

    @Test
    fun extractsBareSharedUrlFromText() {
        assertEquals(
            "https://evil.example/login",
            IncomingLinkSanitizer.extractHttpUrl("https://evil.example/login"),
        )
    }

    @Test
    fun extractsUrlEmbeddedInProse() {
        assertEquals(
            "https://evil.example/login",
            IncomingLinkSanitizer.extractHttpUrl("Hey, check this out https://evil.example/login thanks!"),
        )
    }

    @Test
    fun trimsTrailingSentencePunctuation() {
        assertEquals(
            "https://a.example/p?x=1",
            IncomingLinkSanitizer.extractHttpUrl("See https://a.example/p?x=1."),
        )
        assertEquals(
            "https://a.example/p",
            IncomingLinkSanitizer.extractHttpUrl("(https://a.example/p)"),
        )
    }

    @Test
    fun acceptsUppercaseScheme() {
        assertEquals(
            "HTTPS://a.example/p",
            IncomingLinkSanitizer.extractHttpUrl("HTTPS://a.example/p"),
        )
    }

    @Test
    fun returnsNullForMissingOrBlankPayloads() {
        assertNull(IncomingLinkSanitizer.extractHttpUrl(null))
        assertNull(IncomingLinkSanitizer.extractHttpUrl(""))
        assertNull(IncomingLinkSanitizer.extractHttpUrl("   "))
        assertNull(IncomingLinkSanitizer.extractHttpUrl("no link in this message"))
    }

    @Test
    fun ignoresNonHttpSchemes() {
        assertNull(IncomingLinkSanitizer.extractHttpUrl("ftp://files.example/a"))
        assertNull(IncomingLinkSanitizer.extractHttpUrl("mailto:someone@example.com"))
        assertNull(IncomingLinkSanitizer.extractHttpUrl("javascript:alert(1)"))
        // Custom app deep links must not be routed into the HTTP analysis flow.
        assertNull(IncomingLinkSanitizer.extractHttpUrl("whatsapp://send?text=hi"))
    }

    // ---------------------------------------------------------------
    // Privacy sanitization (tracking params + fragment)
    // ---------------------------------------------------------------

    @Test
    fun stripsTrackingParametersButKeepsLegitimateOnes() {
        assertEquals(
            "https://a.example/p?id=42",
            IncomingLinkSanitizer.sanitizeIncomingUrl(
                "https://a.example/p?utm_source=x&id=42&fbclid=y",
            ),
        )
    }

    @Test
    fun stripsTrackingParameterNamesCaseInsensitively() {
        assertEquals(
            "https://a.example/p",
            IncomingLinkSanitizer.sanitizeIncomingUrl("https://a.example/p?UTM_SOURCE=x&GCLID=y"),
        )
    }

    @Test
    fun stripsFragment() {
        assertEquals(
            "https://a.example/p",
            IncomingLinkSanitizer.sanitizeIncomingUrl("https://a.example/p#section-2"),
        )
    }

    @Test
    fun stripsFragmentAndTrackingTogether() {
        assertEquals(
            "https://a.example/p?keep=1",
            IncomingLinkSanitizer.sanitizeIncomingUrl("https://a.example/p?utm_source=x&keep=1#frag"),
        )
    }

    @Test
    fun keepsUrlUnchangedWhenNothingToStrip() {
        val url = "https://a.example/p?a=1&b=2"
        assertEquals(url, IncomingLinkSanitizer.sanitizeIncomingUrl(url))
        val noQuery = "https://a.example/path"
        assertEquals(noQuery, IncomingLinkSanitizer.sanitizeIncomingUrl(noQuery))
    }

    @Test
    fun sanitizeNeverThrowsAndReturnsMalformedInputUnchanged() {
        // Must not crash on malformed input; returned unchanged and rejected later by validation.
        assertEquals("http://[bad", IncomingLinkSanitizer.sanitizeIncomingUrl("http://[bad"))
        assertEquals("", IncomingLinkSanitizer.sanitizeIncomingUrl(""))
        assertEquals("not a url", IncomingLinkSanitizer.sanitizeIncomingUrl("not a url"))
    }

    // ---------------------------------------------------------------
    // Routing -> existing analysis pipeline contract
    // ---------------------------------------------------------------

    @Test
    fun sanitizedSharedUrlPassesExistingAnalysisValidation() {
        val rawShare = "Look at this https://shop.example/pay?utm_source=wa&order=7#receipt"
        val extracted = IncomingLinkSanitizer.extractHttpUrl(rawShare)
        assertNotNull(extracted)
        val sanitized = IncomingLinkSanitizer.sanitizeIncomingUrl(extracted!!)

        assertEquals("https://shop.example/pay?order=7", sanitized)
        // The sanitized URL must be accepted by the same validator the scan flow uses.
        assertNull(UrlInputValidator.validateSubmittedUrl(sanitized))
    }

    @Test
    fun repeatedSharesOfIdenticalUrlStayDistinguishableByEventId() {
        val first = IncomingLinkRequest(url = "https://a.example/p", eventId = 1)
        val second = IncomingLinkRequest(url = "https://a.example/p", eventId = 2)
        // Equal URLs are not equal events, so the UI routes (instead of skipping) on a repeat share.
        assertEquals(first.url, second.url)
        assertNotEquals(first, second)
    }
}
