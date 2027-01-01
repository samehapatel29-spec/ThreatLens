package com.threatlens.app

import com.threatlens.app.model.AnalysisOutcome
import com.threatlens.app.model.Verdict
import com.threatlens.app.network.AnalysisCallHandle
import com.threatlens.app.network.AnalysisRequestCoordinator
import com.threatlens.app.network.ThreatLensApiClient
import com.threatlens.app.network.UrlInputValidator
import com.threatlens.app.ui.screens.shouldDisplayRiskScore
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

class AnalysisParserAndValidatorTest {

    @Test
    fun parseNoThreatDetected() {
        val json = """
            {
              "request_id": "req-1",
              "verdict": "NO_THREAT_DETECTED",
              "score": 0.08,
              "model_version": "rf-2026-12-01",
              "reasons": []
            }
        """.trimIndent()

        val outcome = ThreatLensApiClient.parseSuccessResponse(json) as AnalysisOutcome.Result
        assertEquals("req-1", outcome.response.requestId)
        assertEquals(Verdict.NO_THREAT_DETECTED, outcome.response.verdict)
        assertEquals(0.08, outcome.response.score ?: -1.0, 0.0001)
        assertEquals("rf-2026-12-01", outcome.response.modelVersion)
        assertTrue(outcome.response.reasons.isEmpty())
    }

    @Test
    fun parseSuspiciousWithReasons() {
        val json = """
            {
              "request_id": "req-2",
              "verdict": "SUSPICIOUS",
              "score": 0.65,
              "model_version": "rf-2026-12-01",
              "reasons": [
                {
                  "code": "IP_HOST",
                  "label": "The link uses a raw IP address instead of a domain name."
                }
              ]
            }
        """.trimIndent()

        val outcome = ThreatLensApiClient.parseSuccessResponse(json) as AnalysisOutcome.Result
        assertEquals(Verdict.SUSPICIOUS, outcome.response.verdict)
        assertEquals(0.65, outcome.response.score ?: -1.0, 0.0001)
        assertEquals(1, outcome.response.reasons.size)
        assertEquals("IP_HOST", outcome.response.reasons[0].code)
    }

    @Test
    fun parseDangerousWithReasons() {
        val json = """
            {
              "request_id": "req-3",
              "verdict": "DANGEROUS",
              "score": 0.93,
              "model_version": "rf-2026-12-01",
              "reasons": [
                {
                  "code": "IP_HOST",
                  "label": "The link uses a raw IP address instead of a domain name."
                }
              ]
            }
        """.trimIndent()

        val outcome = ThreatLensApiClient.parseSuccessResponse(json) as AnalysisOutcome.Result
        assertEquals(Verdict.DANGEROUS, outcome.response.verdict)
        assertEquals(0.93, outcome.response.score ?: -1.0, 0.0001)
    }

    @Test
    fun parseUnknownWithNullScore() {
        val json = """
            {
              "request_id": "req-4",
              "verdict": "UNKNOWN",
              "score": null,
              "model_version": "unavailable",
              "reasons": []
            }
        """.trimIndent()

        val outcome = ThreatLensApiClient.parseSuccessResponse(json) as AnalysisOutcome.Result
        assertEquals(Verdict.UNKNOWN, outcome.response.verdict)
        assertNull(outcome.response.score)
        assertEquals("unavailable", outcome.response.modelVersion)
        assertNotNull(outcome.response.statusNote)
    }

    @Test
    fun invalidJsonAndUnknownVerdictsFailSafeToUnknown() {
        val invalidPayloads = listOf(
            "",
            "not-json",
            """{}""",
            """{"request_id":"r","verdict":"SAFE","score":0.1,"model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"SUSPICIOUS","score":0.5,"model_version":"","reasons":[]}""",
            """{"request_id":"r","verdict":"SUSPICIOUS","score":0.5,"model_version":"v1","reasons":"bad"}""",
        )

        invalidPayloads.forEach { payload ->
            val outcome = ThreatLensApiClient.parseSuccessResponse(payload) as AnalysisOutcome.Result
            assertEquals("Expected UNKNOWN for payload: $payload", Verdict.UNKNOWN, outcome.response.verdict)
            assertNull(outcome.response.score)
        }
    }

    @Test
    fun invalidOrMissingScoreKeepsVerdictAndDropsScore() {
        // Score is optional display metadata; a bad value must never downgrade the verdict.
        val payloads = listOf(
            """{"request_id":"r","verdict":"NO_THREAT_DETECTED","score":1.5,"model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"SUSPICIOUS","score":-0.1,"model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"DANGEROUS","score":"0.9","model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"SUSPICIOUS","model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"DANGEROUS","score":null,"model_version":"v1","reasons":[]}""",
        )

        payloads.forEach { payload ->
            val outcome = ThreatLensApiClient.parseSuccessResponse(payload) as AnalysisOutcome.Result
            assertTrue(
                "Verdict must not be downgraded for payload: $payload",
                outcome.response.verdict != Verdict.UNKNOWN,
            )
            assertNull("Score must be dropped for payload: $payload", outcome.response.score)
        }
    }

    @Test
    fun invalidReasonEntriesAreSkippedWithoutDowngradingVerdict() {
        val json = """
            {
              "request_id": "req-skip",
              "verdict": "SUSPICIOUS",
              "score": 0.5,
              "model_version": "v1",
              "reasons": [
                {"code": "IP_HOST"},
                {"label": "Missing code."},
                {"code": "", "label": ""},
                "not-an-object",
                {"code": "VALID", "label": "A valid reason."}
              ]
            }
        """.trimIndent()

        val outcome = ThreatLensApiClient.parseSuccessResponse(json) as AnalysisOutcome.Result
        assertEquals(Verdict.SUSPICIOUS, outcome.response.verdict)
        assertEquals(0.5, outcome.response.score ?: -1.0, 0.0001)
        assertEquals(1, outcome.response.reasons.size)
        assertEquals("VALID", outcome.response.reasons[0].code)
        assertEquals("A valid reason.", outcome.response.reasons[0].label)
    }

    @Test
    fun httpErrorCodesHandledProperly() {
        val badUrl = ThreatLensApiClient.handleHttpResponse(
            400,
            """{"detail":"Only HTTP and HTTPS URLs are allowed."}""",
        ) as AnalysisOutcome.InputError
        assertEquals("Only HTTP and HTTPS URLs are allowed.", badUrl.message)

        val validationError = ThreatLensApiClient.handleHttpResponse(422, "{}") as AnalysisOutcome.InputError
        assertTrue(validationError.message.contains("HTTP or HTTPS"))

        val serverError = ThreatLensApiClient.handleHttpResponse(503, "down") as AnalysisOutcome.Result
        assertEquals(Verdict.UNKNOWN, serverError.response.verdict)
        assertTrue(serverError.response.statusNote?.contains("503") == true)
    }

    @Test
    fun apiClientSendsExactSchemaToLocalServer() {
        var receivedRequestLine = ""
        var receivedBody = ""

        val responseJson = """
            {
              "request_id": "srv-123",
              "verdict": "SUSPICIOUS",
              "score": 0.72,
              "model_version": "rf-test",
              "reasons": [
                {
                  "code": "IP_HOST",
                  "label": "The link uses a raw IP address instead of a domain name."
                }
              ]
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)

        val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val serverThread = thread(start = true) {
            serverSocket.use { listener ->
                listener.accept().use { socket ->
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
                    receivedRequestLine = reader.readLine().orEmpty()
                    var contentLength = 0
                    while (true) {
                        val headerLine = reader.readLine() ?: break
                        if (headerLine.isEmpty()) break
                        if (headerLine.lowercase().startsWith("content-length:")) {
                            contentLength = headerLine.substringAfter(":").trim().toInt()
                        }
                    }
                    val chars = CharArray(contentLength)
                    var read = 0
                    while (read < contentLength) {
                        val count = reader.read(chars, read, contentLength - read)
                        if (count <= 0) break
                        read += count
                    }
                    receivedBody = String(chars, 0, read)

                    val headers = (
                        "HTTP/1.1 200 OK\r\n" +
                            "Content-Type: application/json\r\n" +
                            "Content-Length: ${responseJson.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.UTF_8)
                    socket.getOutputStream().apply {
                        write(headers)
                        write(responseJson)
                        flush()
                    }
                }
            }
        }

        try {
            val port = serverSocket.localPort
            val client = ThreatLensApiClient()
            val outcome = client.analyzeUrl("http://127.0.0.1:$port", "http://192.168.1.1/login")
            serverThread.join(3_000)

            assertTrue(receivedRequestLine.startsWith("POST /api/v1/analyze "))

            val sentJson = JSONObject(receivedBody)
            assertEquals(2, sentJson.length())
            assertEquals("http://192.168.1.1/login", sentJson.getString("url"))
            val sentVersion = sentJson.getString("client_version")
            assertEquals(ThreatLensApiClient.DEFAULT_CLIENT_VERSION, sentVersion)
            assertTrue(sentVersion.length in 1..ThreatLensApiClient.MAX_CLIENT_VERSION_LENGTH)
            assertFalse(sentVersion.any { it.isWhitespace() || it.code < 32 || it.code == 127 })

            val result = outcome as AnalysisOutcome.Result
            assertEquals("srv-123", result.response.requestId)
            assertEquals(Verdict.SUSPICIOUS, result.response.verdict)
            assertEquals(0.72, result.response.score ?: -1.0, 0.0001)
            assertEquals("IP_HOST", result.response.reasons[0].code)
        } finally {
            serverSocket.close()
        }
    }

    @Test
    fun clientVersionNormalizationCompliesWithBackendRules() {
        assertEquals("0.1.0", ThreatLensApiClient.normalizeClientVersion(""))
        assertEquals("0.1.0", ThreatLensApiClient.normalizeClientVersion("   \t\n"))
        assertEquals("1.2.3-beta", ThreatLensApiClient.normalizeClientVersion(" 1.2.3-beta\n "))
        assertEquals("1.2.3", ThreatLensApiClient.normalizeClientVersion("1.2\u0000.3\u007F"))
        val truncated = ThreatLensApiClient.normalizeClientVersion("v" + "1".repeat(50))
        assertEquals(ThreatLensApiClient.MAX_CLIENT_VERSION_LENGTH, truncated.length)
        assertFalse(truncated.any { it.isWhitespace() || it.code < 32 || it.code == 127 })
    }

    @Test
    fun unreachableServerReturnsUnknownNotSafe() {
        val tempSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val unusedPort = tempSocket.localPort
        tempSocket.close()

        val client = ThreatLensApiClient(
            connectTimeoutMs = 1_500,
            readTimeoutMs = 1_500,
        )
        val outcome = client.analyzeUrl("http://127.0.0.1:$unusedPort", "https://example.com") as AnalysisOutcome.Result
        assertEquals(Verdict.UNKNOWN, outcome.response.verdict)
        assertNull(outcome.response.score)
        assertNotNull(outcome.response.statusNote)
    }

    @Test
    fun urlInputValidatorMatchesBackendRules() {
        assertNull(UrlInputValidator.validateSubmittedUrl("https://example.com/login"))
        assertNull(UrlInputValidator.validateSubmittedUrl("http://192.168.1.1:8080/check"))

        assertNotNull(UrlInputValidator.validateSubmittedUrl(""))
        assertNotNull(UrlInputValidator.validateSubmittedUrl("example.com/login"))
        assertNotNull(UrlInputValidator.validateSubmittedUrl("ftp://example.com"))
        assertNotNull(UrlInputValidator.validateSubmittedUrl("https://user:pass@example.com"))
        assertNotNull(UrlInputValidator.validateSubmittedUrl("https://example.com/a b"))
        assertNotNull(UrlInputValidator.validateSubmittedUrl("https://example.com/" + "a".repeat(2048)))
    }

    @Test
    fun baseUrlValidatorHandlesTrailingSlashAndInvalidInputs() {
        val (normalized, err) = UrlInputValidator.validateBaseUrl(" http://10.0.2.2:8000/ ")
        assertNull(err)
        assertEquals("http://10.0.2.2:8000", normalized)

        val (bad, badErr) = UrlInputValidator.validateBaseUrl("10.0.2.2:8000")
        assertNull(bad)
        assertNotNull(badErr)

        listOf(
            "http://10.0.2.2:8000/api/v1",
            "http://10.0.2.2:8000/api/v1/analyze",
            "http://10.0.2.2:8000?debug=1",
            "http://10.0.2.2:8000/?debug=1",
            "http://10.0.2.2:8000#section",
            "http://10.0.2.2:8000/#section",
        ).forEach { invalidBase ->
            val (result, error) = UrlInputValidator.validateBaseUrl(invalidBase)
            assertNull("Expected base URL to be rejected: $invalidBase", result)
            assertNotNull("Expected error message for base URL: $invalidBase", error)
        }
    }

    @Test
    fun unknownVerdictNeverDisplaysRiskScoreEvenWhenNonNull() {
        val unknownWithScore = com.threatlens.app.model.AnalysisResponse(
            requestId = "req-unknown-score",
            verdict = Verdict.UNKNOWN,
            score = 0.85,
            modelVersion = "unverified",
            reasons = emptyList(),
        )
        val unknownWithoutScore = unknownWithScore.copy(score = null)
        val safeWithScore = unknownWithScore.copy(verdict = Verdict.NO_THREAT_DETECTED)
        val suspiciousWithScore = unknownWithScore.copy(verdict = Verdict.SUSPICIOUS)
        val dangerousWithScore = unknownWithScore.copy(verdict = Verdict.DANGEROUS)
        val safeWithoutScore = safeWithScore.copy(score = null)

        assertFalse(shouldDisplayRiskScore(unknownWithScore))
        assertFalse(shouldDisplayRiskScore(unknownWithoutScore))
        assertFalse(shouldDisplayRiskScore(safeWithoutScore))
        assertTrue(shouldDisplayRiskScore(safeWithScore))
        assertTrue(shouldDisplayRiskScore(suspiciousWithScore))
        assertTrue(shouldDisplayRiskScore(dangerousWithScore))
    }

    @Test
    fun parseAllFourCurrentBackendReasonCodes() {
        val json = """
            {
              "request_id": "req-reasons",
              "verdict": "DANGEROUS",
              "score": 0.91,
              "model_version": "rf-2026-12-01",
              "reasons": [
                { "code": "IP_HOST", "label": "IP address used as hostname" },
                { "code": "NO_HTTPS", "label": "Connection does not use HTTPS" },
                { "code": "AT_SYMBOL", "label": "URL contains an @ symbol" },
                { "code": "SUSPICIOUS_KEYWORDS", "label": "URL contains suspicious keywords" }
              ]
            }
        """.trimIndent()

        val outcome = ThreatLensApiClient.parseSuccessResponse(json) as AnalysisOutcome.Result
        assertEquals(Verdict.DANGEROUS, outcome.response.verdict)
        assertEquals(
            listOf("IP_HOST", "NO_HTTPS", "AT_SYMBOL", "SUSPICIOUS_KEYWORDS"),
            outcome.response.reasons.map { it.code },
        )
        assertEquals(
            listOf(
                "IP address used as hostname",
                "Connection does not use HTTPS",
                "URL contains an @ symbol",
                "URL contains suspicious keywords",
            ),
            outcome.response.reasons.map { it.label },
        )
    }

    @Test
    fun readTimeoutReturnsUnknownNotSafe() {
        val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val serverThread = thread(start = true) {
            try {
                serverSocket.accept().use {
                    Thread.sleep(1_200)
                }
            } catch (_: Exception) {
                // Socket closed after client timeout.
            }
        }

        try {
            val port = serverSocket.localPort
            val client = ThreatLensApiClient(
                clientVersion = "0.1.0",
                connectTimeoutMs = 1_000,
                readTimeoutMs = 300,
            )
            val outcome = client.analyzeUrl(
                "http://127.0.0.1:$port",
                "https://example.com/login",
            ) as AnalysisOutcome.Result

            assertEquals(Verdict.UNKNOWN, outcome.response.verdict)
            assertNull(outcome.response.score)
            assertTrue(outcome.response.statusNote?.contains("timed out") == true)
        } finally {
            serverSocket.close()
            serverThread.join(2_000)
        }
    }

    @Test
    fun retryRepeatsRequestWithOriginalUrl() {
        val receivedUrls = mutableListOf<String>()
        val targetUrl = "https://example.com/verify"
        val serverSocket = ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))

        val serverThread = thread(start = true) {
            serverSocket.use { listener ->
                repeat(2) { attempt ->
                    listener.accept().use { socket ->
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
                        reader.readLine() // request line
                        var contentLength = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.lowercase().startsWith("content-length:")) {
                                contentLength = line.substringAfter(":").trim().toInt()
                            }
                        }
                        val buf = CharArray(contentLength)
                        var read = 0
                        while (read < contentLength) {
                            val n = reader.read(buf, read, contentLength - read)
                            if (n <= 0) break
                            read += n
                        }
                        receivedUrls += JSONObject(String(buf, 0, read)).getString("url")

                        val status = if (attempt == 0) "503 Service Unavailable" else "200 OK"
                        val body = if (attempt == 0) {
                            """{"detail":"temporary outage"}"""
                        } else {
                            """
                                {
                                  "request_id": "retry-ok",
                                  "verdict": "NO_THREAT_DETECTED",
                                  "score": 0.05,
                                  "model_version": "rf-test",
                                  "reasons": []
                                }
                            """.trimIndent()
                        }.toByteArray(Charsets.UTF_8)

                        val headers = (
                            "HTTP/1.1 $status\r\n" +
                                "Content-Type: application/json\r\n" +
                                "Content-Length: ${body.size}\r\n" +
                                "Connection: close\r\n\r\n"
                            ).toByteArray(Charsets.UTF_8)
                        socket.getOutputStream().apply {
                            write(headers)
                            write(body)
                            flush()
                        }
                    }
                }
            }
        }

        try {
            val port = serverSocket.localPort
            val client = ThreatLensApiClient(clientVersion = "0.1.0")
            val first = client.analyzeUrl("http://127.0.0.1:$port", targetUrl) as AnalysisOutcome.Result
            assertEquals(Verdict.UNKNOWN, first.response.verdict)

            val second = client.analyzeUrl("http://127.0.0.1:$port", targetUrl) as AnalysisOutcome.Result
            serverThread.join(3_000)

            assertEquals(Verdict.NO_THREAT_DETECTED, second.response.verdict)
            assertEquals("retry-ok", second.response.requestId)
            assertEquals(listOf(targetUrl, targetUrl), receivedUrls)
        } finally {
            serverSocket.close()
        }
    }

    @Test
    fun preCancelledCallReturnsCancelledWithoutConnecting() {
        val handle = AnalysisCallHandle()
        handle.cancel()

        val client = ThreatLensApiClient(clientVersion = "0.1.0")
        val outcome = client.analyzeUrl("http://127.0.0.1:1", "https://example.com", handle)
        assertEquals(AnalysisOutcome.Cancelled, outcome)
    }

    @Test
    fun midFlightCancelReturnsCancelledAndNextRequestSucceeds() {
        val serverSocket = ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))
        val firstAccepted = java.util.concurrent.CountDownLatch(1)

        val serverThread = thread(start = true) {
            serverSocket.use { listener ->
                // First request: hold open until cancelled.
                try {
                    listener.accept().use {
                        firstAccepted.countDown()
                        Thread.sleep(3_000)
                    }
                } catch (_: Exception) {
                    // Expected on disconnect.
                }
                // Second request: respond promptly.
                listener.accept().use { socket ->
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
                    reader.readLine()
                    var contentLength = 0
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("content-length:")) {
                            contentLength = line.substringAfter(":").trim().toInt()
                        }
                    }
                    val buf = CharArray(contentLength)
                    var read = 0
                    while (read < contentLength) {
                        val n = reader.read(buf, read, contentLength - read)
                        if (n <= 0) break
                        read += n
                    }
                    val body = """
                        {
                          "request_id": "after-cancel",
                          "verdict": "NO_THREAT_DETECTED",
                          "score": 0.04,
                          "model_version": "rf-test",
                          "reasons": []
                        }
                    """.trimIndent().toByteArray(Charsets.UTF_8)
                    val headers = (
                        "HTTP/1.1 200 OK\r\n" +
                            "Content-Type: application/json\r\n" +
                            "Content-Length: ${body.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.UTF_8)
                    socket.getOutputStream().apply {
                        write(headers)
                        write(body)
                        flush()
                    }
                }
            }
        }

        try {
            val port = serverSocket.localPort
            val client = ThreatLensApiClient(
                clientVersion = "0.1.0",
                connectTimeoutMs = 2_000,
                readTimeoutMs = 5_000,
            )
            val handle = AnalysisCallHandle()
            var firstOutcome: AnalysisOutcome? = null

            val requestThread = thread(start = true) {
                firstOutcome = client.analyzeUrl("http://127.0.0.1:$port", "https://example.com", handle)
            }

            assertTrue(firstAccepted.await(2, java.util.concurrent.TimeUnit.SECONDS))
            handle.cancel()
            requestThread.join(2_000)
            assertEquals(AnalysisOutcome.Cancelled, firstOutcome)

            // Subsequent request starts and succeeds cleanly.
            val secondOutcome = client.analyzeUrl("http://127.0.0.1:$port", "https://example.com")
            val result = secondOutcome as AnalysisOutcome.Result
            assertEquals("after-cancel", result.response.requestId)
            assertEquals(Verdict.NO_THREAT_DETECTED, result.response.verdict)
            serverThread.join(2_000)
        } finally {
            serverSocket.close()
        }
    }

    @Test
    fun urlInputValidatorMatchesBackendEdgeCases() {
        // Legitimate URLs must remain accepted.
        val validUrls = listOf(
            "https://example.com",
            "http://example.com:8080/path:with:colon?ref=a@b",
            "http://192.168.1.1:8080/login",
            "https://[2001:db8::1]:8443/check",
            "https://sub.domain.co.uk/login",
        )
        validUrls.forEach { url ->
            assertNull("Expected valid URL: $url", UrlInputValidator.validateSubmittedUrl(url))
        }

        // Invalid edge cases matching backend/main.py must be rejected.
        val invalidUrls = listOf(
            "https://example.com:/login",
            "https://[::1]:/login",
            "https://example.com:0/login",
            "https://example.com:65536/login",
            "https://example.com:abc/login",
            "https://example.com:80:90/login",
            "https://@example.com/login",
            "https://:@example.com/login",
            "https://example.com\\@evil.com",
            "https://example..com/login",
            "https://.example.com/login",
            "https://-example.com/login",
            "https://[invalid-ipv6/login",
            "https://999.999.999.999/login",
            "https://example.com/\tlogin",
        )
        invalidUrls.forEach { url ->
            assertNotNull("Expected invalid URL: $url", UrlInputValidator.validateSubmittedUrl(url))
        }
    }

    // --------------------------------------------------
    // Concurrency, Cancellation & Executor Shutdown Tests
    // --------------------------------------------------

    private fun awaitCondition(timeoutMs: Long = 2_000, predicate: () -> Boolean): Boolean {
        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        while (System.nanoTime() < deadline) {
            if (predicate()) return true
            Thread.sleep(5)
        }
        return predicate()
    }

    @Test
    fun cancellationRacingWithShutdownDoesNotCrash() {
        val preShutdownCancelExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
        preShutdownCancelExecutor.shutdownNow()

        val coordinator = AnalysisRequestCoordinator(
            cancelExecutor = preShutdownCancelExecutor,
        )
        val started = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        var capturedHandle: AnalysisCallHandle? = null

        val accepted = coordinator.submit(
            execute = { handle ->
                capturedHandle = handle
                started.countDown()
                try {
                    release.await(2, java.util.concurrent.TimeUnit.SECONDS)
                } catch (_: InterruptedException) {
                    // Expected on dispose().
                }
                AnalysisOutcome.Cancelled
            },
            deliver = { _, _ -> },
        )

        assertTrue(accepted)
        assertTrue(started.await(2, java.util.concurrent.TimeUnit.SECONDS))

        // Must not throw RejectedExecutionException AND must still cancel the handle via fallback.
        coordinator.cancelActive()
        coordinator.dispose()
        coordinator.cancelActive()
        release.countDown()

        assertTrue(awaitCondition { capturedHandle?.isCancelled() == true })
        assertFalse(coordinator.hasActiveHandle())
    }

    @Test
    fun cancelActiveRacingWithDisposeAlwaysCancelsCapturedHandle() {
        repeat(25) {
            val coordinator = AnalysisRequestCoordinator()
            val started = java.util.concurrent.CountDownLatch(1)
            val barrier = java.util.concurrent.CountDownLatch(1)
            val release = java.util.concurrent.CountDownLatch(1)
            val handleRef = java.util.concurrent.atomic.AtomicReference<AnalysisCallHandle?>()

            assertTrue(
                coordinator.submit(
                    execute = { handle ->
                        handleRef.set(handle)
                        started.countDown()
                        try {
                            release.await(2, java.util.concurrent.TimeUnit.SECONDS)
                        } catch (_: InterruptedException) {
                            // Expected on dispose().
                        }
                        AnalysisOutcome.Cancelled
                    },
                    deliver = { _, _ -> },
                ),
            )
            assertTrue(started.await(2, java.util.concurrent.TimeUnit.SECONDS))

            val tCancel = thread(start = true) {
                barrier.await(2, java.util.concurrent.TimeUnit.SECONDS)
                coordinator.cancelActive()
            }
            val tDispose = thread(start = true) {
                barrier.await(2, java.util.concurrent.TimeUnit.SECONDS)
                coordinator.dispose()
            }
            barrier.countDown()
            tCancel.join(2_000)
            tDispose.join(2_000)
            release.countDown()

            val handle = handleRef.get()
            assertNotNull(handle)
            assertTrue(
                "Captured handle must actually be cancelled during cancelActive/dispose race",
                awaitCondition { handle?.isCancelled() == true },
            )
            assertFalse(coordinator.hasActiveHandle())
        }
    }

    @Test
    fun submitRacingWithDisposeAlwaysCancelsBothHandles() {
        repeat(25) {
            val coordinator = AnalysisRequestCoordinator()
            val firstStarted = java.util.concurrent.CountDownLatch(1)
            val releaseAll = java.util.concurrent.CountDownLatch(1)
            val barrier = java.util.concurrent.CountDownLatch(1)
            val firstHandle = java.util.concurrent.atomic.AtomicReference<AnalysisCallHandle?>()
            val secondHandle = java.util.concurrent.atomic.AtomicReference<AnalysisCallHandle?>()
            val secondAccepted = java.util.concurrent.atomic.AtomicBoolean(false)

            assertTrue(
                coordinator.submit(
                    execute = { handle ->
                        firstHandle.set(handle)
                        firstStarted.countDown()
                        try {
                            releaseAll.await(2, java.util.concurrent.TimeUnit.SECONDS)
                        } catch (_: InterruptedException) {
                            // Expected on dispose().
                        }
                        AnalysisOutcome.Cancelled
                    },
                    deliver = { _, _ -> },
                ),
            )
            assertTrue(firstStarted.await(2, java.util.concurrent.TimeUnit.SECONDS))

            val tSubmit = thread(start = true) {
                barrier.await(2, java.util.concurrent.TimeUnit.SECONDS)
                val accepted = coordinator.submit(
                    execute = { handle ->
                        secondHandle.set(handle)
                        try {
                            releaseAll.await(2, java.util.concurrent.TimeUnit.SECONDS)
                        } catch (_: InterruptedException) {
                            // Expected on dispose().
                        }
                        AnalysisOutcome.Cancelled
                    },
                    deliver = { _, _ -> },
                )
                secondAccepted.set(accepted)
            }
            val tDispose = thread(start = true) {
                barrier.await(2, java.util.concurrent.TimeUnit.SECONDS)
                coordinator.dispose()
            }

            barrier.countDown()
            tSubmit.join(2_000)
            tDispose.join(2_000)
            releaseAll.countDown()

            assertTrue(
                "First handle must always be cancelled during submit/dispose race",
                awaitCondition { firstHandle.get()?.isCancelled() == true },
            )
            if (secondAccepted.get()) {
                assertTrue(
                    "Accepted second request must capture its handle",
                    awaitCondition { secondHandle.get() != null },
                )
                assertNotNull(secondHandle.get())
                assertTrue(
                    "Accepted second handle must also be cancelled after dispose",
                    awaitCondition { secondHandle.get()?.isCancelled() == true },
                )
            }
            assertFalse(coordinator.hasActiveHandle())
        }
    }

    @Test
    fun handleCapturedImmediatelyBeforeRejectingShutdownStillCancelsOffMainThread() {
        val delegate = java.util.concurrent.Executors.newSingleThreadExecutor()
        val rejectCalls = java.util.concurrent.atomic.AtomicBoolean(false)
        val rejectingCancelExecutor = object : java.util.concurrent.AbstractExecutorService() {
            override fun execute(command: Runnable) {
                if (rejectCalls.get()) {
                    throw java.util.concurrent.RejectedExecutionException("simulated shutdown race")
                }
                delegate.execute(command)
            }
            override fun shutdown() {
                rejectCalls.set(true)
                delegate.shutdown()
            }
            override fun shutdownNow(): MutableList<Runnable> {
                rejectCalls.set(true)
                return delegate.shutdownNow()
            }
            override fun isShutdown(): Boolean = rejectCalls.get() || delegate.isShutdown
            override fun isTerminated(): Boolean = delegate.isTerminated
            override fun awaitTermination(timeout: Long, unit: java.util.concurrent.TimeUnit): Boolean =
                delegate.awaitTermination(timeout, unit)
        }

        val disconnectThreadName = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val disconnected = java.util.concurrent.CountDownLatch(1)
        val callerThreadName = Thread.currentThread().name

        val fakeConnection = object : java.net.HttpURLConnection(java.net.URL("http://127.0.0.1")) {
            override fun disconnect() {
                disconnectThreadName.set(Thread.currentThread().name)
                disconnected.countDown()
            }
            override fun usingProxy(): Boolean = false
            override fun connect() = Unit
        }

        val coordinator = AnalysisRequestCoordinator(cancelExecutor = rejectingCancelExecutor)
        val started = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val handleRef = java.util.concurrent.atomic.AtomicReference<AnalysisCallHandle?>()

        assertTrue(
            coordinator.submit(
                execute = { handle ->
                    handle.attach(fakeConnection)
                    handleRef.set(handle)
                    started.countDown()
                    try {
                        release.await(2, java.util.concurrent.TimeUnit.SECONDS)
                    } catch (_: InterruptedException) {
                        // Expected on dispose().
                    }
                    AnalysisOutcome.Cancelled
                },
                deliver = { _, _ -> },
            ),
        )
        assertTrue(started.await(2, java.util.concurrent.TimeUnit.SECONDS))

        // Flip executor to rejecting state right before cancelActive() runs.
        rejectCalls.set(true)
        coordinator.cancelActive()
        coordinator.dispose()
        release.countDown()

        assertTrue(
            "HttpURLConnection.disconnect() must actually run even when cancelExecutor rejects",
            disconnected.await(2, java.util.concurrent.TimeUnit.SECONDS),
        )
        assertTrue(handleRef.get()?.isCancelled() == true)
        assertTrue(
            "disconnect() must NOT run on the calling/main thread",
            disconnectThreadName.get() != null && disconnectThreadName.get() != callerThreadName,
        )
        delegate.shutdownNow()
    }

    @Test
    fun repeatedCancellationIsIdempotentAndSafe() {
        val coordinator = AnalysisRequestCoordinator()
        try {
            val started = java.util.concurrent.CountDownLatch(1)
            val finish = java.util.concurrent.CountDownLatch(1)
            val delivered = java.util.concurrent.CopyOnWriteArrayList<AnalysisOutcome>()
            var capturedHandle: AnalysisCallHandle? = null

            val accepted = coordinator.submit(
                execute = { handle ->
                    capturedHandle = handle
                    started.countDown()
                    try {
                        finish.await(2, java.util.concurrent.TimeUnit.SECONDS)
                    } catch (_: InterruptedException) {
                        // Expected on dispose().
                    }
                    if (handle.isCancelled()) AnalysisOutcome.Cancelled
                    else AnalysisOutcome.InputError("should-not-deliver")
                },
                deliver = { _, outcome -> delivered += outcome },
            )

            assertTrue(accepted)
            assertTrue(started.await(2, java.util.concurrent.TimeUnit.SECONDS))

            repeat(10) {
                coordinator.cancelActive()
                capturedHandle?.cancel()
            }

            finish.countDown()
            assertTrue(awaitCondition { capturedHandle?.isCancelled() == true })
            assertFalse(coordinator.hasActiveHandle())
            assertTrue(delivered.isEmpty())
        } finally {
            coordinator.dispose()
        }
    }

    @Test
    fun rapidCancelFollowedByNewScanSucceedsImmediately() {
        val coordinator = AnalysisRequestCoordinator()
        try {
            val firstStarted = java.util.concurrent.CountDownLatch(1)
            val firstCanExit = java.util.concurrent.CountDownLatch(1)
            val firstExited = java.util.concurrent.CountDownLatch(1)
            val secondDelivered = java.util.concurrent.CountDownLatch(1)
            val handles = java.util.concurrent.CopyOnWriteArrayList<AnalysisCallHandle>()
            val deliveredIds = java.util.concurrent.CopyOnWriteArrayList<String>()

            assertTrue(
                coordinator.submit(
                    execute = { handle ->
                        handles += handle
                        firstStarted.countDown()
                        firstCanExit.await(3, java.util.concurrent.TimeUnit.SECONDS)
                        firstExited.countDown()
                        AnalysisOutcome.Result(
                            com.threatlens.app.model.AnalysisResponse(
                                requestId = "stale-first",
                                verdict = Verdict.UNKNOWN,
                                score = null,
                                modelVersion = "unavailable",
                                reasons = emptyList(),
                            ),
                        )
                    },
                    deliver = { _, outcome ->
                        if (outcome is AnalysisOutcome.Result) {
                            deliveredIds += outcome.response.requestId
                        }
                    },
                ),
            )
            assertTrue(firstStarted.await(2, java.util.concurrent.TimeUnit.SECONDS))

            // Cancel first request and immediately start a second request before first exits.
            coordinator.cancelActive()

            assertTrue(
                coordinator.submit(
                    execute = { handle ->
                        handles += handle
                        AnalysisOutcome.Result(
                            com.threatlens.app.model.AnalysisResponse(
                                requestId = "fresh-second",
                                verdict = Verdict.NO_THREAT_DETECTED,
                                score = 0.05,
                                modelVersion = "rf-test",
                                reasons = emptyList(),
                            ),
                        )
                    },
                    deliver = { _, outcome ->
                        if (outcome is AnalysisOutcome.Result) {
                            deliveredIds += outcome.response.requestId
                            secondDelivered.countDown()
                        }
                    },
                ),
            )

            // Second scan must finish WITHOUT waiting for firstCanExit.
            assertTrue(secondDelivered.await(2, java.util.concurrent.TimeUnit.SECONDS))
            firstCanExit.countDown()
            assertTrue(firstExited.await(2, java.util.concurrent.TimeUnit.SECONDS))

            assertEquals(2, handles.size)
            assertTrue(handles[0] !== handles[1])
            assertTrue(awaitCondition { handles[0].isCancelled() })
            assertFalse(coordinator.hasActiveHandle())
            assertEquals(listOf("fresh-second"), deliveredIds)
        } finally {
            coordinator.dispose()
        }
    }

    @Test
    fun oldRequestCompletingAfterNewRequestCannotOverwriteState() {
        val coordinator = AnalysisRequestCoordinator()
        try {
            val firstStarted = java.util.concurrent.CountDownLatch(1)
            val firstExited = java.util.concurrent.CountDownLatch(1)
            val secondFinished = java.util.concurrent.CountDownLatch(1)
            val releaseFirst = java.util.concurrent.CountDownLatch(1)
            val delivered = java.util.concurrent.CopyOnWriteArrayList<String>()
            var firstToken = -1
            var secondToken = -1

            assertTrue(
                coordinator.submit(
                    execute = {
                        firstToken = coordinator.activeToken()
                        firstStarted.countDown()
                        releaseFirst.await(2, java.util.concurrent.TimeUnit.SECONDS)
                        firstExited.countDown()
                        // Simulate a slow old request still returning a result.
                        AnalysisOutcome.Result(
                            com.threatlens.app.model.AnalysisResponse(
                                requestId = "old-request",
                                verdict = Verdict.DANGEROUS,
                                score = 0.99,
                                modelVersion = "rf-old",
                                reasons = emptyList(),
                            ),
                        )
                    },
                    deliver = { _, outcome ->
                        if (outcome is AnalysisOutcome.Result) {
                            delivered += outcome.response.requestId
                        }
                    },
                ),
            )
            assertTrue(firstStarted.await(2, java.util.concurrent.TimeUnit.SECONDS))

            // Start new request (invalidates first request's token).
            assertTrue(
                coordinator.submit(
                    execute = {
                        secondToken = coordinator.activeToken()
                        AnalysisOutcome.Result(
                            com.threatlens.app.model.AnalysisResponse(
                                requestId = "new-request",
                                verdict = Verdict.NO_THREAT_DETECTED,
                                score = 0.02,
                                modelVersion = "rf-new",
                                reasons = emptyList(),
                            ),
                        )
                    },
                    deliver = { token, outcome ->
                        if (coordinator.isCurrent(token) && outcome is AnalysisOutcome.Result) {
                            delivered += outcome.response.requestId
                            secondFinished.countDown()
                        }
                    },
                ),
            )

            assertTrue(secondFinished.await(2, java.util.concurrent.TimeUnit.SECONDS))
            // Now let old request finish after new request already completed.
            releaseFirst.countDown()
            assertTrue(firstExited.await(2, java.util.concurrent.TimeUnit.SECONDS))

            assertFalse(coordinator.isCurrent(firstToken))
            assertTrue(coordinator.isCurrent(secondToken))
            assertFalse(coordinator.hasActiveHandle())
            assertEquals(listOf("new-request"), delivered)
        } finally {
            coordinator.dispose()
        }
    }

    @Test
    fun boundedExecutorRejectsSafelyWhenSaturated() {
        val singleThreadPool = java.util.concurrent.ThreadPoolExecutor(
            1,
            1,
            10L,
            java.util.concurrent.TimeUnit.SECONDS,
            java.util.concurrent.SynchronousQueue(),
        )
        val coordinator = AnalysisRequestCoordinator(requestExecutor = singleThreadPool)
        val firstStarted = java.util.concurrent.CountDownLatch(1)
        val releaseFirst = java.util.concurrent.CountDownLatch(1)

        try {
            assertTrue(
                coordinator.submit(
                    execute = {
                        firstStarted.countDown()
                        releaseFirst.await(2, java.util.concurrent.TimeUnit.SECONDS)
                        AnalysisOutcome.Cancelled
                    },
                    deliver = { _, _ -> },
                ),
            )
            assertTrue(firstStarted.await(2, java.util.concurrent.TimeUnit.SECONDS))

            // Second submit must return false safely instead of crashing or spawning unbounded threads.
            val accepted = coordinator.submit(
                execute = { AnalysisOutcome.Cancelled },
                deliver = { _, _ -> },
            )
            assertFalse(accepted)
            assertFalse(coordinator.hasActiveHandle())
        } finally {
            releaseFirst.countDown()
            coordinator.dispose()
        }
    }
}
