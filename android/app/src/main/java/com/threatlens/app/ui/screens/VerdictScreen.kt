package com.threatlens.app.ui.screens

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.threatlens.app.model.AnalysisResponse
import com.threatlens.app.model.Reason
import com.threatlens.app.model.Verdict
import com.threatlens.app.ui.components.BrandHeader
import com.threatlens.app.ui.components.InfoRow
import com.threatlens.app.ui.components.ReasonCard
import com.threatlens.app.ui.components.SectionCard
import com.threatlens.app.ui.components.ThreatLensShieldBadge
import com.threatlens.app.ui.components.verdictSymbol
import com.threatlens.app.ui.theme.ThreatLensTheme
import com.threatlens.app.ui.theme.VerdictDangerousAccent
import com.threatlens.app.ui.theme.VerdictDangerousContainer
import com.threatlens.app.ui.theme.VerdictDangerousDarkContainer
import com.threatlens.app.ui.theme.VerdictSafeAccent
import com.threatlens.app.ui.theme.VerdictSafeContainer
import com.threatlens.app.ui.theme.VerdictSafeDarkContainer
import com.threatlens.app.ui.theme.VerdictSuspiciousAccent
import com.threatlens.app.ui.theme.VerdictSuspiciousContainer
import com.threatlens.app.ui.theme.VerdictSuspiciousDarkContainer
import com.threatlens.app.ui.theme.VerdictUnknownAccent
import com.threatlens.app.ui.theme.VerdictUnknownContainer
import com.threatlens.app.ui.theme.VerdictUnknownDarkContainer
import java.util.Locale

private data class VerdictPresentation(
    val title: String,
    val subtitle: String,
    val bannerMessage: String,
    val accent: Color,
    val container: Color,
)

@Composable
private fun verdictPresentation(verdict: Verdict, statusNote: String?): VerdictPresentation {
    val isDark = isSystemInDarkTheme()
    return when (verdict) {
        Verdict.NO_THREAT_DETECTED -> VerdictPresentation(
            title = "No Threat Detected",
            subtitle = "ThreatLens did not find phishing indicators for this URL.",
            bannerMessage = "Even when no threat is detected, always double-check the domain before entering passwords or payment information.",
            accent = VerdictSafeAccent,
            container = if (isDark) VerdictSafeDarkContainer else VerdictSafeContainer,
        )

        Verdict.SUSPICIOUS -> VerdictPresentation(
            title = "Suspicious URL",
            subtitle = "This link shows risk signals that deserve extra caution.",
            bannerMessage = "Do not enter sensitive information on this website unless you independently verify it is genuine.",
            accent = VerdictSuspiciousAccent,
            container = if (isDark) VerdictSuspiciousDarkContainer else VerdictSuspiciousContainer,
        )

        Verdict.DANGEROUS -> VerdictPresentation(
            title = "Dangerous URL",
            subtitle = "High phishing risk detected. Do not visit this website.",
            bannerMessage = "Strong warning: Visiting this URL may expose your passwords, personal information, or financial accounts. Close or ignore this link.",
            accent = VerdictDangerousAccent,
            container = if (isDark) VerdictDangerousDarkContainer else VerdictDangerousContainer,
        )

        Verdict.UNKNOWN -> VerdictPresentation(
            title = "Unable to Verify",
            subtitle = "ThreatLens could not confirm whether this URL is safe.",
            bannerMessage = statusNote
                ?: "This link could not be verified. Never assume an unverified link is safe — proceed only if you trust the source.",
            accent = VerdictUnknownAccent,
            container = if (isDark) VerdictUnknownDarkContainer else VerdictUnknownContainer,
        )
    }
}

@Composable
fun VerdictScreen(
    submittedUrl: String,
    response: AnalysisResponse,
    onCheckAnother: () -> Unit,
    onRetry: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val presentation = verdictPresentation(response.verdict, response.statusNote)

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            BrandHeader()

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = presentation.container,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    ThreatLensShieldBadge(
                        symbol = verdictSymbol(response.verdict),
                        backgroundColor = presentation.accent,
                        symbolColor = Color.White,
                        size = 76.dp,
                    )

                    Text(
                        text = presentation.title,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center,
                    )

                    Text(
                        text = presentation.subtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center,
                    )
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surface,
                tonalElevation = 1.dp,
            ) {
                Text(
                    text = presentation.bannerMessage,
                    modifier = Modifier.padding(16.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = if (response.verdict == Verdict.DANGEROUS || response.verdict == Verdict.UNKNOWN) {
                        FontWeight.Medium
                    } else {
                        FontWeight.Normal
                    },
                    color = if (response.verdict == Verdict.DANGEROUS) {
                        VerdictDangerousAccent
                    } else {
                        MaterialTheme.colorScheme.onSurface
                    },
                )
            }

            SectionCard(title = "Checked URL") {
                Text(
                    text = submittedUrl,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (response.score != null) {
                val clamped = response.score.coerceIn(0.0, 1.0)
                val percent = (clamped * 100).toInt()
                SectionCard(title = "Risk Score") {
                    Text(
                        text = String.format(Locale.US, "%d%%  (%.4f)", percent, clamped),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = presentation.accent,
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    LinearProgressIndicator(
                        progress = { clamped.toFloat() },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(10.dp),
                        color = presentation.accent,
                        trackColor = MaterialTheme.colorScheme.surfaceVariant,
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "0% indicates lowest predicted risk; 100% indicates highest predicted risk.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (response.reasons.isNotEmpty()) {
                SectionCard(title = "Detected Signals") {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        response.reasons.forEach { reason ->
                            ReasonCard(reason = reason, accentColor = presentation.accent)
                        }
                    }
                }
            }

            SectionCard(title = "Analysis Details") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    InfoRow(label = "Verdict Code", value = response.verdict.apiValue)
                    InfoRow(label = "Model Version", value = response.modelVersion)
                    InfoRow(label = "Request ID", value = response.requestId)
                }
            }

            if (response.verdict == Verdict.UNKNOWN) {
                OutlinedButton(
                    onClick = onRetry,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("Retry Analysis")
                }
            }

            Button(
                onClick = onCheckAnother,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                ),
            ) {
                Text(
                    text = "Check Another URL",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun SafeVerdictPreview() {
    ThreatLensTheme {
        VerdictScreen(
            submittedUrl = "https://example.com",
            response = AnalysisResponse(
                requestId = "req-safe-001",
                verdict = Verdict.NO_THREAT_DETECTED,
                score = 0.08,
                modelVersion = "rf-2026-12-01",
                reasons = emptyList(),
            ),
            onCheckAnother = {},
            onRetry = {},
        )
    }
}

@Preview(showBackground = true)
@Composable
private fun SuspiciousVerdictPreview() {
    ThreatLensTheme {
        VerdictScreen(
            submittedUrl = "http://192.168.1.1/login",
            response = AnalysisResponse(
                requestId = "req-susp-001",
                verdict = Verdict.SUSPICIOUS,
                score = 0.62,
                modelVersion = "rf-2026-12-01",
                reasons = listOf(
                    Reason("IP_HOST", "The link uses a raw IP address instead of a domain name."),
                ),
            ),
            onCheckAnother = {},
            onRetry = {},
        )
    }
}

@Preview(showBackground = true)
@Composable
private fun DangerousVerdictPreview() {
    ThreatLensTheme {
        VerdictScreen(
            submittedUrl = "http://192.168.1.1/verify-bank",
            response = AnalysisResponse(
                requestId = "req-dang-001",
                verdict = Verdict.DANGEROUS,
                score = 0.94,
                modelVersion = "rf-2026-12-01",
                reasons = listOf(
                    Reason("IP_HOST", "The link uses a raw IP address instead of a domain name."),
                ),
            ),
            onCheckAnother = {},
            onRetry = {},
        )
    }
}

@Preview(showBackground = true)
@Composable
private fun UnknownVerdictPreview() {
    ThreatLensTheme {
        VerdictScreen(
            submittedUrl = "https://example.com/login",
            response = AnalysisResponse(
                requestId = "unavailable",
                verdict = Verdict.UNKNOWN,
                score = null,
                modelVersion = "unavailable",
                reasons = emptyList(),
                statusNote = "Could not connect to the ThreatLens backend. Ensure the server is running and reachable from this device.",
            ),
            onCheckAnother = {},
            onRetry = {},
        )
    }
}
