package com.threatlens.app.network

import android.util.Log
import com.threatlens.app.model.AnalysisOutcome
import com.threatlens.app.model.AnalysisResponse
import com.threatlens.app.model.Reason
import com.threatlens.app.model.Verdict
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Thread-safe handle allowing an in-flight HttpURLConnection analysis call to be
 * cancelled safely without race conditions between connect and disconnect.
 */
class AnalysisCallHandle {
    private val lock = Any()
    private var cancelled = false
    private var activeConnection: HttpURLConnection? = null

    fun isCancelled(): Boolean = synchronized(lock) { cancelled }

    internal fun attach(connection: HttpURLConnection): Boolean = synchronized(lock) {
        if (cancelled) {
            false
        } else {
            activeConnection = connection
            true
        }
    }

    internal fun detach(connection: HttpURLConnection) {
        synchronized(lock) {
            if (activeConnection === connection) {
                activeConnection = null
            }
        }
    }

    /**
     * Marks the call cancelled and disconnects any active connection outside the lock.
     * Invoke off the main UI thread to avoid NetworkOnMainThreadException on strict devices.
     */
    fun cancel() {
        val connectionToClose = synchronized(lock) {
            if (cancelled) {
                return
            }
            cancelled = true
            val conn = activeConnection
            activeConnection = null
            conn
        }
        try {
            connectionToClose?.disconnect()
        } catch (_: Exception) {
            // Best-effort abort; caller already ignores cancelled outcomes.
        }
    }
}

private fun daemonThreadFactory(prefix: String): ThreadFactory {
    val counter = AtomicInteger(1)
    return ThreadFactory { runnable ->
        Thread(runnable, "$prefix-${counter.getAndIncrement()}").apply {
            isDaemon = true
        }
    }
}

/**
 * Coordinates per-request [AnalysisCallHandle] lifecycle, stale-callback filtering,
 * bounded request execution, and shutdown-safe cancellation dispatch.
 */
internal class AnalysisRequestCoordinator(
    private val requestExecutor: ExecutorService = ThreadPoolExecutor(
        2,
        4,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        daemonThreadFactory("threatlens-api"),
    ).apply {
        allowCoreThreadTimeOut(true)
    },
    private val cancelExecutor: ExecutorService = Executors.newSingleThreadExecutor(
        daemonThreadFactory("threatlens-cancel"),
    ),
) {
    private val lock = Any()
    private var activeRequestId = 0
    private var activeCallHandle: AnalysisCallHandle? = null
    private var disposed = false
    private var cancelExecutorShutdown = false

    fun activeToken(): Int = synchronized(lock) { activeRequestId }

    fun isCurrent(requestToken: Int): Boolean = synchronized(lock) {
        !disposed && activeRequestId == requestToken
    }

    fun hasActiveHandle(): Boolean = synchronized(lock) { activeCallHandle != null }

    /**
     * Starts a request with its own token and [AnalysisCallHandle].
     * Returns true if accepted for execution, false if disposed or executor saturated.
     */
    fun submit(
        execute: (AnalysisCallHandle) -> AnalysisOutcome,
        deliver: (Int, AnalysisOutcome) -> Unit,
    ): Boolean {
        val callHandle = AnalysisCallHandle()
        val requestToken: Int
        val previousFallback: AnalysisCallHandle?

        synchronized(lock) {
            if (disposed) {
                return false
            }
            requestToken = ++activeRequestId
            val previousHandle = activeCallHandle
            activeCallHandle = callHandle
            previousFallback = if (previousHandle != null && !enqueueCancelLocked(previousHandle)) {
                previousHandle
            } else {
                null
            }
        }

        // Run fallback cancellation outside lock and off the calling/main thread.
        if (previousFallback != null) {
            fallbackCancelOffMainThread(previousFallback)
        }

        return try {
            requestExecutor.execute {
                val outcome = execute(callHandle)
                val shouldDeliver = synchronized(lock) {
                    if (disposed || activeRequestId != requestToken) {
                        false
                    } else {
                        if (activeCallHandle === callHandle) {
                            activeCallHandle = null
                        }
                        true
                    }
                }
                if (shouldDeliver) {
                    deliver(requestToken, outcome)
                }
            }
            true
        } catch (_: RejectedExecutionException) {
            val rejectedFallback = synchronized(lock) {
                if (activeRequestId == requestToken && activeCallHandle === callHandle) {
                    activeCallHandle = null
                }
                if (!enqueueCancelLocked(callHandle)) callHandle else null
            }
            if (rejectedFallback != null) {
                fallbackCancelOffMainThread(rejectedFallback)
            }
            false
        }
    }

    /**
     * Cancels the currently active request (if any) safely, even if repeated or
     * racing with [dispose] / executor shutdown.
     */
    fun cancelActive() {
        val fallbackHandle = synchronized(lock) {
            activeRequestId += 1
            val handle = activeCallHandle
            activeCallHandle = null
            if (handle != null && !enqueueCancelLocked(handle)) {
                handle
            } else {
                null
            }
        }
        if (fallbackHandle != null) {
            fallbackCancelOffMainThread(fallbackHandle)
        }
    }

    /**
     * Marks disposed, enqueues cancellation for any active handle under lock BEFORE
     * shutting down the cancel executor, and interrupts in-flight request workers.
     */
    fun dispose() {
        val fallbackHandle: AnalysisCallHandle?
        synchronized(lock) {
            if (disposed) {
                return
            }
            disposed = true
            activeRequestId += 1
            val handle = activeCallHandle
            activeCallHandle = null
            fallbackHandle = if (handle != null && !enqueueCancelLocked(handle)) {
                handle
            } else {
                null
            }
            cancelExecutorShutdown = true
            try {
                cancelExecutor.shutdown()
            } catch (_: Exception) {
                // Safe cleanup.
            }
        }
        try {
            requestExecutor.shutdownNow()
        } catch (_: Exception) {
            // Safe cleanup.
        }
        if (fallbackHandle != null) {
            fallbackCancelOffMainThread(fallbackHandle)
        }
    }

    /**
     * Must be called while holding [lock]. Enqueues cancellation on [cancelExecutor]
     * strictly before shutdown; returns false if the executor cannot accept the task.
     */
    private fun enqueueCancelLocked(handle: AnalysisCallHandle): Boolean {
        if (cancelExecutorShutdown || cancelExecutor.isShutdown) {
            return false
        }
        return try {
            cancelExecutor.execute {
                handle.cancel()
            }
            true
        } catch (_: RejectedExecutionException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Guarantees cancellation still runs off the calling/main thread when
     * [cancelExecutor] is already shut down or rejects the task.
     */
    private fun fallbackCancelOffMainThread(handle: AnalysisCallHandle) {
        if (handle.isCancelled()) {
            return
        }
        try {
            Thread(
                { handle.cancel() },
                "threatlens-cancel-fallback",
            ).apply {
                isDaemon = true
                start()
            }
        } catch (_: Exception) {
            // Never crash UI thread on cancellation fallback failure.
        }
    }
}

class ThreatLensApiClient(
    // Sent as required `client_version` field in POST /api/v1/analyze.
    private val clientVersion: String = DEFAULT_CLIENT_VERSION,
    private val connectTimeoutMs: Int = 8_000,
    private val readTimeoutMs: Int = 12_000,
) {
    private val sanitizedClientVersion: String = normalizeClientVersion(clientVersion)
    /**
     * Calls POST /api/v1/analyze synchronously. Must be invoked off the main thread.
     * Any network error, timeout, non-2xx server error, or invalid JSON payload
     * maps safely to an UNKNOWN verdict or InputError — never to a safe verdict.
     * If [callHandle] is cancelled, returns [AnalysisOutcome.Cancelled].
     */
    fun analyzeUrl(
        baseUrl: String,
        submittedUrl: String,
        callHandle: AnalysisCallHandle? = null,
    ): AnalysisOutcome {
        if (callHandle?.isCancelled() == true) {
            return AnalysisOutcome.Cancelled
        }

        val (normalizedBase, baseError) = UrlInputValidator.validateBaseUrl(baseUrl)
        if (baseError != null || normalizedBase == null) {
            return AnalysisOutcome.InputError(baseError ?: "Invalid backend server URL.")
        }

        val endpoint = "$normalizedBase/api/v1/analyze"
        var connection: HttpURLConnection? = null

        // TEMP DIAGNOSTIC: trace the exact runtime request URL (adb logcat -s ThreatLensApi).
        Log.i(LOG_TAG, "Requesting POST $endpoint (client_version=$sanitizedClientVersion)")

        return try {
            val requestBody = JSONObject()
                .put("url", submittedUrl)
                .put("client_version", sanitizedClientVersion)
                .toString()
                .toByteArray(Charsets.UTF_8)

            val openedConnection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                doOutput = true
                useCaches = false
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("Accept", "application/json")
                setFixedLengthStreamingMode(requestBody.size)
            }

            if (callHandle != null && !callHandle.attach(openedConnection)) {
                openedConnection.disconnect()
                return AnalysisOutcome.Cancelled
            }
            connection = openedConnection

            openedConnection.outputStream.use { output ->
                output.write(requestBody)
            }

            if (callHandle?.isCancelled() == true) {
                return AnalysisOutcome.Cancelled
            }

            val statusCode = openedConnection.responseCode
            val stream = if (statusCode in 200..299) {
                openedConnection.inputStream
            } else {
                openedConnection.errorStream
            }
            val bodyText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()

            // TEMP DIAGNOSTIC: confirm the backend was actually reached.
            Log.i(LOG_TAG, "Response HTTP $statusCode from $endpoint (${bodyText.length} chars)")

            if (callHandle?.isCancelled() == true) {
                return AnalysisOutcome.Cancelled
            }

            handleHttpResponse(statusCode, bodyText)
        } catch (e: SocketTimeoutException) {
            logFailure(endpoint, e)
            if (callHandle?.isCancelled() == true) {
                AnalysisOutcome.Cancelled
            } else {
                unknownOutcome(
                    note = "The request timed out while contacting the ThreatLens backend.",
                )
            }
        } catch (e: UnknownHostException) {
            logFailure(endpoint, e)
            if (callHandle?.isCancelled() == true) {
                AnalysisOutcome.Cancelled
            } else {
                unknownOutcome(
                    note = "Could not resolve the ThreatLens backend host. Check the server URL in settings.",
                )
            }
        } catch (e: ConnectException) {
            logFailure(endpoint, e)
            if (callHandle?.isCancelled() == true) {
                AnalysisOutcome.Cancelled
            } else {
                unknownOutcome(
                    note = "Could not connect to the ThreatLens backend. Ensure the server is running and reachable from this device.",
                )
            }
        } catch (e: IOException) {
            logFailure(endpoint, e)
            if (callHandle?.isCancelled() == true) {
                AnalysisOutcome.Cancelled
            } else {
                unknownOutcome(
                    note = "A network error occurred while contacting the ThreatLens backend.",
                )
            }
        } catch (e: Exception) {
            logFailure(endpoint, e)
            if (callHandle?.isCancelled() == true) {
                AnalysisOutcome.Cancelled
            } else {
                unknownOutcome(
                    note = "An unexpected error occurred during verification.",
                )
            }
        } finally {
            connection?.let { conn ->
                callHandle?.detach(conn)
                try {
                    conn.disconnect()
                } catch (_: Exception) {
                    // Safe cleanup.
                }
            }
        }
    }

    internal companion object {
        // TEMP DIAGNOSTIC: filter logs with: adb logcat -s ThreatLensApi
        private const val LOG_TAG = "ThreatLensApi"
        const val DEFAULT_CLIENT_VERSION = "0.1.0"
        const val MAX_CLIENT_VERSION_LENGTH = 30

        fun normalizeClientVersion(raw: String): String {
            val cleaned = raw
                .filterNot { it.isWhitespace() || it.code < 32 || it.code == 127 }
                .take(MAX_CLIENT_VERSION_LENGTH)
            return cleaned.ifEmpty { DEFAULT_CLIENT_VERSION }
        }

        private fun logFailure(endpoint: String, error: Exception) {
            Log.e(LOG_TAG, "Network failure for $endpoint: ${error.javaClass.name}: ${error.message}", error)
        }

        fun handleHttpResponse(statusCode: Int, bodyText: String): AnalysisOutcome {
            return when (statusCode) {
                in 200..299 -> parseSuccessResponse(bodyText)
                400 -> AnalysisOutcome.InputError(
                    parseErrorDetail(bodyText)
                        ?: "The submitted URL was rejected as invalid.",
                )
                422 -> AnalysisOutcome.InputError(
                    "Please enter a valid HTTP or HTTPS URL (maximum 2048 characters).",
                )
                else -> unknownOutcome(
                    note = "ThreatLens backend is unavailable right now (HTTP $statusCode).",
                )
            }
        }

        fun parseSuccessResponse(bodyText: String): AnalysisOutcome {
            if (bodyText.isBlank()) {
                return unknownOutcome("The backend returned an empty response.")
            }

            val json = try {
                JSONObject(bodyText)
            } catch (_: Exception) {
                return unknownOutcome("The backend returned an invalid JSON response.")
            }

            val requestId = json.optString("request_id", "").takeIf {
                json.has("request_id") && !json.isNull("request_id") && it.isNotBlank()
            } ?: return unknownOutcome("The backend response is missing a request ID.")

            val verdictRaw = if (json.has("verdict") && !json.isNull("verdict")) {
                json.opt("verdict") as? String
            } else {
                null
            }
            val verdict = Verdict.fromApiValue(verdictRaw)
                ?: return unknownOutcome("The backend returned an unrecognized verdict.")

            // Score is optional display metadata only. A missing, non-numeric, or
            // out-of-range value is dropped (null) and must never change the verdict.
            val score = if (!json.has("score") || json.isNull("score")) {
                null
            } else {
                (json.opt("score") as? Number)
                    ?.toDouble()
                    ?.takeIf { it.isFinite() && it in 0.0..1.0 }
            }

            val modelVersion = if (json.has("model_version") && !json.isNull("model_version")) {
                (json.opt("model_version") as? String)?.takeIf { it.isNotBlank() }
                    ?: return unknownOutcome("The backend returned an invalid model version.")
            } else {
                return unknownOutcome("The backend response is missing model version metadata.")
            }

            val reasons = if (!json.has("reasons") || json.isNull("reasons")) {
                return unknownOutcome("The backend response is missing the reasons list.")
            } else {
                val array = json.opt("reasons") as? JSONArray
                    ?: return unknownOutcome("The backend returned malformed reasons data.")
                parseReasons(array)
            }

            val statusNote = if (verdict == Verdict.UNKNOWN) {
                if (modelVersion == "unavailable") {
                    "The ThreatLens detection model is currently unavailable, so this link could not be verified."
                } else {
                    "The backend could not assign a verified risk verdict for this link."
                }
            } else {
                null
            }

            return AnalysisOutcome.Result(
                AnalysisResponse(
                    requestId = requestId,
                    verdict = verdict,
                    score = score,
                    modelVersion = modelVersion,
                    reasons = reasons,
                    statusNote = statusNote,
                ),
            )
        }

        private fun parseReasons(array: JSONArray): List<Reason> {
            val result = mutableListOf<Reason>()
            for (index in 0 until array.length()) {
                // A malformed individual reason is skipped; it must not downgrade the verdict.
                val item = array.opt(index) as? JSONObject ?: continue
                val code = item.opt("code") as? String ?: continue
                val label = item.opt("label") as? String ?: continue
                if (code.isBlank() || label.isBlank()) continue
                result += Reason(code = code, label = label)
            }
            return result
        }

        private fun parseErrorDetail(bodyText: String): String? {
            if (bodyText.isBlank()) return null
            return try {
                val detail = JSONObject(bodyText).opt("detail")
                (detail as? String)?.takeIf { it.isNotBlank() }
            } catch (_: Exception) {
                null
            }
        }

        private fun unknownOutcome(note: String): AnalysisOutcome.Result =
            AnalysisOutcome.Result(
                AnalysisResponse(
                    requestId = "unavailable",
                    verdict = Verdict.UNKNOWN,
                    score = null,
                    modelVersion = "unavailable",
                    reasons = emptyList(),
                    statusNote = note,
                ),
            )
    }
}
