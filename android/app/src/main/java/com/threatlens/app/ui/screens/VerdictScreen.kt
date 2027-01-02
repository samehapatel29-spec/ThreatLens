package com.threatlens.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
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
import com.threatlens.app.ui.components.ElevatedSurfaceCard
import com.threatlens.app.ui.components.InfoRow
import com.threatlens.app.ui.components.PrimaryCtaButton
import com.threatlens.app.ui.components.ReasonCard
import com.threatlens.app.ui.components.ResponsiveContentColumn
import com.threatlens.app.ui.components.SecondaryOutlineButton
import com.threatlens.app.ui.components.SectionCard
import com.threatlens.app.ui.components.StatusPill
import com.threatlens.app.ui.components.ThreatLensShieldBadge
import com.threatlens.app.ui.components.verdictSymbol
import com.threatlens.app.ui.theme.AppBackground
import com.threatlens.app.ui.theme.BorderSubtle
import com.threatlens.app.ui.theme.CardSurface
import com.threatlens.app.ui.theme.SoftSurface
import com.threatlens.app.ui.theme.TextPrimary
import com.threatlens.app.ui.theme.TextSecondary
import com.threatlens.app.ui.theme.ThreatLensTheme
import com.threatlens.app.ui.theme.VerdictDangerousAccent
import com.threatlens.app.ui.theme.VerdictDangerousBorder
import com.threatlens.app.ui.theme.VerdictDangerousIcon
import com.threatlens.app.ui.theme.VerdictDangerousSurface
import com.threatlens.app.ui.theme.VerdictSafeAccent
import com.threatlens.app.ui.theme.VerdictSafeBorder
import com.threatlens.app.ui.theme.VerdictSafeIcon
import com.threatlens.app.ui.theme.VerdictSafeSurface
import com.threatlens.app.ui.theme.VerdictSuspiciousAccent
import com.threatlens.app.ui.theme.VerdictSuspiciousBorder
import com.threatlens.app.ui.theme.VerdictSuspiciousIcon
import com.threatlens.app.ui.theme.VerdictSuspiciousSurface
import com.threatlens.app.ui.theme.VerdictUnknownAccent
import com.threatlens.app.ui.theme.VerdictUnknownBorder
import com.threatlens.app.ui.theme.VerdictUnknownIcon
import com.threatlens.app.ui.theme.VerdictUnknownSurface
import java.util.Locale

private data class VerdictPresentation(
    val badgeText: String,
    val title: String,
    val subtitle: String,
    val calloutTitle: String,
    val calloutMessage: String,
    val accent: Color,
    val iconColor: Color,
    val surfaceColor: Color,
    val borderColor: Color,
)

private fun verdictPresentation(verdict: Verdict, statusNote: String?): VerdictPresentation =
    when (verdict) {
        Verdict.NO_THREAT_DETECTED -> VerdictPresentation(
            badgeText = "LOW RISK",
            title = "No Threat Detected",
            subtitle = "ThreatLens found no phishing indicators for this link.",
            calloutTitle = "Stay mindful online",
            calloutMessage = "Even when no threat is detected, verify the domain spelling before entering passwords or payment information.",
            accent = VerdictSafeAccent,
            iconColor = VerdictSafeIcon,
            surfaceColor = VerdictSafeSurface,
            borderColor = VerdictSafeBorder,
        )

        Verdict.SUSPICIOUS -> VerdictPresentation(
            badgeText = "CAUTION ADVISED",
            title = "Suspicious URL",
            subtitle = "This link shows risk signals that require extra caution.",
            calloutTitle = "Proceed with caution",
            calloutMessage = "Avoid entering passwords, OTPs, or financial details unless you independently confirm this site is authentic.",
            accent = VerdictSuspiciousAccent,
            iconColor = VerdictSuspiciousIcon,
            surfaceColor = VerdictSuspiciousSurface,
            borderColor = VerdictSuspiciousBorder,
        )

        Verdict.DANGEROUS -> VerdictPresentation(
            badgeText = "HIGH RISK",
            title = "Dangerous URL",
            subtitle = "Strong phishing risk detected. Do not visit this website.",
            calloutTitle = "Do not open this link",
            calloutMessage = "Visiting this URL may expose your passwords, personal data, or financial accounts. Close or ignore this link immediately.",
            accent = VerdictDangerousAccent,
            iconColor = VerdictDangerousIcon,
            surfaceColor = VerdictDangerousSurface,
            borderColor = VerdictDangerousBorder,
        )

        Verdict.UNKNOWN -> VerdictPresentation(
            badgeText = "UNVERIFIED",
            title = "Unable to Verify",
            subtitle = "ThreatLens could not confirm whether this URL is safe.",
            calloutTitle = "Do not treat this link as safe",
            calloutMessage = statusNote
                ?: "This link could not be verified right now. Never assume an unverified URL is safe — proceed only if you fully trust the sender.",
            accent = VerdictUnknownAccent,
            iconColor = VerdictUnknownIcon,
            surfaceColor = VerdictUnknownSurface,
            borderColor = VerdictUnknownBorder,
        )
    }

internal fun shouldDisplayRiskScore(response: AnalysisResponse): Boolean =
    response.verdict != Verdict.UNKNOWN && response.score != null

@Composable
fun VerdictScreen(
    submittedUrl: String,
    response: AnalysisResponse,
    onCheckAnother: () -> Unit,
    onRetry: () -> Unit,
    onOpenInBrowser: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val presentation = verdictPresentation(response.verdict, response.statusNote)

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = AppBackground,
        bottomBar = {
            Surface(color = CardSurface) {
                Column {
                    HorizontalDivider(thickness = 1.dp, color = BorderSubtle)
                    ResponsiveContentColumn(
                        modifier = Modifier
                            .navigationBarsPadding()
                            .padding(horizontal = 20.dp, vertical = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        if (response.verdict == Verdict.UNKNOWN) {
                            SecondaryOutlineButton(
                                text = "Retry Analysis",
                                onClick = onRetry,
                            )
                        }
                        SecondaryOutlineButton(
                    text = "Open in Browser",
                    onClick = onOpenInBrowser,
                )
                        PrimaryCtaButton(
                            text = "Check Another URL",
                            onClick = onCheckAnother,
                        )
                    }
                }
            }
        },
    ) { innerPadding ->
        ResponsiveContentColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            BrandHeader(showStatusPill = false)

            // Verdict Hero Card (white surface with subtle verdict-colored border & halo)
            ElevatedSurfaceCard(
                cornerRadius = 22.dp,
                borderColor = presentation.borderColor,
                containerColor = CardSurface,
                shadowElevation = 6.dp,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 26.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    ThreatLensShieldBadge(
                        symbol = verdictSymbol(response.verdict),
                        backgroundColor = presentation.iconColor,
                        symbolColor = Color.White,
                        haloColor = presentation.surfaceColor,
                        contentDescriptionText = "${presentation.title} shield icon",
                        size = 76.dp,
                    )

                    StatusPill(
                        text = presentation.badgeText,
                        containerColor = presentation.surfaceColor,
                        contentColor = presentation.accent,
                        borderColor = presentation.borderColor,
                        dotColor = presentation.iconColor,
                    )

                    Text(
                        text = presentation.title,
                        style = MaterialTheme.typography.headlineSmall,
                        color = TextPrimary,
                        textAlign = TextAlign.Center,
                    )

                    Text(
                        text = presentation.subtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary,
                        textAlign = TextAlign.Center,
                    )
                }
            }

            // Semantic callout card
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = presentation.surfaceColor,
                border = BorderStroke(1.dp, presentation.borderColor),
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Box(
                        modifier = Modifier
                            .width(4.dp)
                            .height(44.dp)
                            .background(
                                color = presentation.iconColor,
                                shape = RoundedCornerShape(4.dp),
                            ),
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = presentation.calloutTitle,
                            style = MaterialTheme.typography.titleSmall,
                            color = presentation.accent,
                        )
                        Text(
                            text = presentation.calloutMessage,
                            style = MaterialTheme.typography.bodyMedium,
                            color = TextPrimary,
                        )
                    }
                }
            }

            // Checked URL card
            SectionCard(title = "Checked URL") {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = SoftSurface,
                    border = BorderStroke(1.dp, BorderSubtle),
                ) {
                    Text(
                        text = submittedUrl,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextPrimary,
                        maxLines = 3,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            // Risk score card (never displayed for UNKNOWN, even if backend returned a score)
            if (shouldDisplayRiskScore(response)) {
                val clamped = response.score!!.coerceIn(0.0, 1.0)
                val percent = (clamped * 100).toInt()
                SectionCard(
                    title = "Risk Score",
                    trailing = {
                        Text(
                            text = String.format(Locale.US, "%d%%", percent),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = presentation.accent,
                        )
                    },
                ) {
                    LinearProgressIndicator(
                        progress = { clamped.toFloat() },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(10.dp)
                            .clip(RoundedCornerShape(8.dp)),
                        color = presentation.iconColor,
                        trackColor = SoftSurface,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "Lower risk (0%)",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary,
                        )
                        Text(
                            text = String.format(Locale.US, "Raw: %.4f", clamped),
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary,
                        )
                    }
                }
            }

            // Detected signal reasons
            if (response.reasons.isNotEmpty()) {
                SectionCard(
                    title = "Detected Signals",
                    trailing = {
                        StatusPill(
                            text = "${response.reasons.size}",
                            containerColor = presentation.surfaceColor,
                            contentColor = presentation.accent,
                            borderColor = presentation.borderColor,
                        )
                    },
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        response.reasons.forEach { reason ->
                            ReasonCard(
                                reason = reason,
                                accentColor = presentation.accent,
                                badgeBackground = presentation.surfaceColor,
                                badgeBorder = presentation.borderColor,
                            )
                        }
                    }
                }
            }

            // Analysis details card
            SectionCard(title = "Analysis Details") {
                Column {
                    InfoRow(
                        label = "Verdict Code",
                        value = response.verdict.apiValue,
                        showDivider = true,
                    )
                    InfoRow(
                        label = "Model Version",
                        value = response.modelVersion,
                        showDivider = true,
                    )
                    InfoRow(
                        label = "Request ID",
                        value = response.requestId,
                        showDivider = false,
                    )
                }
            }

            Spacer(modifier = Modifier.height(4.dp))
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
                    Reason("IP_HOST", "IP address used as hostname"),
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
                    Reason("IP_HOST", "IP address used as hostname"),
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
