package com.threatlens.app.model

enum class Verdict(val apiValue: String) {
    NO_THREAT_DETECTED("NO_THREAT_DETECTED"),
    SUSPICIOUS("SUSPICIOUS"),
    DANGEROUS("DANGEROUS"),
    UNKNOWN("UNKNOWN");

    companion object {
        fun fromApiValue(value: String?): Verdict? =
            entries.firstOrNull { it.apiValue == value }
    }
}

data class Reason(
    val code: String,
    val label: String,
)

/**
 * Mirrors FastAPI AnalysisResponse from POST /api/v1/analyze.
 */
data class AnalysisResponse(
    val requestId: String,
    val verdict: Verdict,
    val score: Double?,
    val modelVersion: String,
    val reasons: List<Reason>,
    val statusNote: String? = null,
)

sealed interface AnalysisOutcome {
    data class Result(val response: AnalysisResponse) : AnalysisOutcome
    data class InputError(val message: String) : AnalysisOutcome
    data object Cancelled : AnalysisOutcome
}
