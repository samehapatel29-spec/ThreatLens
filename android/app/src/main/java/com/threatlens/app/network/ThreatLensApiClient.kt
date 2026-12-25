package com.threatlens.app.network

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

class ThreatLensApiClient(
    private val clientVersion: String,
    private val connectTimeoutMs: Int = 8_000,
    private val readTimeoutMs: Int = 12_000,
) {
    /**
     * Calls POST /api/v1/analyze synchronously. Must be invoked off the main thread.
     * Any network error, timeout, non-2xx server error, or invalid JSON payload
     * maps safely to an UNKNOWN verdict or InputError — never to a safe verdict.
     */
    fun analyzeUrl(baseUrl: String, submittedUrl: String): AnalysisOutcome {
        val (normalizedBase, baseError) = UrlInputValidator.validateBaseUrl(baseUrl)
        if (baseError != null || normalizedBase == null) {
            return AnalysisOutcome.InputError(baseError ?: "Invalid backend server URL.")
        }

        val endpoint = "$normalizedBase/api/v1/analyze"
        var connection: HttpURLConnection? = null

        return try {
            val requestBody = JSONObject()
                .put("url", submittedUrl)
                .put("client_version", clientVersion)
                .toString()
                .toByteArray(Charsets.UTF_8)

            connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                doOutput = true
                useCaches = false
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("Accept", "application/json")
                setFixedLengthStreamingMode(requestBody.size)
            }

            connection.outputStream.use { output ->
                output.write(requestBody)
            }

            val statusCode = connection.responseCode
            val stream = if (statusCode in 200..299) {
                connection.inputStream
            } else {
                connection.errorStream
            }
            val bodyText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()

            handleHttpResponse(statusCode, bodyText)
        } catch (_: SocketTimeoutException) {
            unknownOutcome(
                note = "The request timed out while contacting the ThreatLens backend.",
            )
        } catch (_: UnknownHostException) {
            unknownOutcome(
                note = "Could not resolve the ThreatLens backend host. Check the server URL in settings.",
            )
        } catch (_: ConnectException) {
            unknownOutcome(
                note = "Could not connect to the ThreatLens backend. Ensure the server is running and reachable from this device.",
            )
        } catch (_: IOException) {
            unknownOutcome(
                note = "A network error occurred while contacting the ThreatLens backend.",
            )
        } catch (_: Exception) {
            unknownOutcome(
                note = "An unexpected error occurred during verification.",
            )
        } finally {
            connection?.disconnect()
        }
    }

    internal companion object {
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

            val score = if (!json.has("score") || json.isNull("score")) {
                null
            } else {
                val rawScore = json.opt("score")
                if (rawScore !is Number) {
                    return unknownOutcome("The backend returned an invalid risk score.")
                }
                val parsed = rawScore.toDouble()
                if (!parsed.isFinite() || parsed !in 0.0..1.0) {
                    return unknownOutcome("The backend returned an out-of-range risk score.")
                }
                parsed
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
                    ?: return unknownOutcome("The backend returned an invalid reason entry.")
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

        private fun parseReasons(array: JSONArray): List<Reason>? {
            val result = mutableListOf<Reason>()
            for (index in 0 until array.length()) {
                val item = array.opt(index) as? JSONObject ?: return null
                val code = item.opt("code") as? String ?: return null
                val label = item.opt("label") as? String ?: return null
                if (code.isBlank() || label.isBlank()) return null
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
