package com.threatlens.app

import com.threatlens.app.model.AnalysisOutcome
import com.threatlens.app.model.Verdict
import com.threatlens.app.network.ThreatLensApiClient
import com.threatlens.app.network.UrlInputValidator
import org.json.JSONObject
import org.junit.Assert.assertEquals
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
            """{"request_id":"r","verdict":"NO_THREAT_DETECTED","score":1.5,"model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"NO_THREAT_DETECTED","score":-0.1,"model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"NO_THREAT_DETECTED","score":"0.1","model_version":"v1","reasons":[]}""",
            """{"request_id":"r","verdict":"SUSPICIOUS","score":0.5,"model_version":"","reasons":[]}""",
            """{"request_id":"r","verdict":"SUSPICIOUS","score":0.5,"model_version":"v1","reasons":"bad"}""",
            """{"request_id":"r","verdict":"SUSPICIOUS","score":0.5,"model_version":"v1","reasons":[{"code":"IP_HOST"}]}""",
        )

        invalidPayloads.forEach { payload ->
            val outcome = ThreatLensApiClient.parseSuccessResponse(payload) as AnalysisOutcome.Result
            assertEquals("Expected UNKNOWN for payload: $payload", Verdict.UNKNOWN, outcome.response.verdict)
            assertNull(outcome.response.score)
        }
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
            val client = ThreatLensApiClient(clientVersion = "0.1.0")
            val outcome = client.analyzeUrl("http://127.0.0.1:$port", "http://192.168.1.1/login")
            serverThread.join(3_000)

            assertTrue(receivedRequestLine.startsWith("POST /api/v1/analyze "))

            val sentJson = JSONObject(receivedBody)
            assertEquals("http://192.168.1.1/login", sentJson.getString("url"))
            assertEquals("0.1.0", sentJson.getString("client_version"))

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
    fun unreachableServerReturnsUnknownNotSafe() {
        val tempSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val unusedPort = tempSocket.localPort
        tempSocket.close()

        val client = ThreatLensApiClient(
            clientVersion = "0.1.0",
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
}
