package com.threatlens.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.threatlens.app.ui.components.ElevatedSurfaceCard
import com.threatlens.app.ui.components.PrimaryCtaButton
import com.threatlens.app.ui.components.ResponsiveContentColumn
import com.threatlens.app.ui.components.ShieldSymbol
import com.threatlens.app.ui.components.SmallIconBadge
import com.threatlens.app.ui.components.StatusPill
import com.threatlens.app.ui.components.ThreatLensShieldBadge
import com.threatlens.app.ui.theme.AppBackground
import com.threatlens.app.ui.theme.BorderSubtle
import com.threatlens.app.ui.theme.BrandTeal
import com.threatlens.app.ui.theme.BrandTealBorder
import com.threatlens.app.ui.theme.BrandTealDark
import com.threatlens.app.ui.theme.BrandTealTint
import com.threatlens.app.ui.theme.CardSurface
import com.threatlens.app.ui.theme.TextPrimary
import com.threatlens.app.ui.theme.TextSecondary
import com.threatlens.app.ui.theme.ThreatLensTheme

@Composable
fun OnboardingScreen(
    onGetStarted: () -> Unit,
    modifier: Modifier = Modifier,
) {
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
                    ) {
                        PrimaryCtaButton(
                            text = "Get Started",
                            onClick = onGetStarted,
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Submitted links are analyzed securely without opening them in a browser.",
                            modifier = Modifier.fillMaxWidth(),
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary,
                            textAlign = TextAlign.Center,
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
                .padding(horizontal = 20.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            ElevatedSurfaceCard(cornerRadius = 22.dp, shadowElevation = 6.dp) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 30.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    ThreatLensShieldBadge(
                        symbol = ShieldSymbol.LENS,
                        backgroundColor = BrandTeal,
                        symbolColor = Color.White,
                        haloColor = BrandTealTint,
                        size = 84.dp,
                    )

                    Spacer(modifier = Modifier.height(18.dp))

                    StatusPill(
                        text = "AI-POWERED SECURITY",
                        containerColor = BrandTealTint,
                        contentColor = BrandTealDark,
                        borderColor = BrandTealBorder,
                        dotColor = BrandTeal,
                    )

                    Spacer(modifier = Modifier.height(14.dp))

                    Text(
                        text = "ThreatLens",
                        style = MaterialTheme.typography.headlineLarge,
                        color = TextPrimary,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(modifier = Modifier.height(6.dp))

                    Text(
                        text = "Check before you click.",
                        style = MaterialTheme.typography.titleMedium,
                        color = BrandTealDark,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(modifier = Modifier.height(12.dp))

                    Text(
                        text = "Phishing links disguise themselves as trusted sites to steal passwords and financial data. ThreatLens inspects suspicious URLs and delivers clear risk verdicts before you open them.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = TextSecondary,
                        textAlign = TextAlign.Center,
                    )
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "HOW IT WORKS",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )

                OnboardingFeatureCard(
                    symbol = ShieldSymbol.LINK,
                    title = "Submit a suspicious link",
                    description = "Paste any full HTTP or HTTPS URL you want checked prior to visiting.",
                )

                OnboardingFeatureCard(
                    symbol = ShieldSymbol.LOCK,
                    title = "Risk pattern inspection",
                    description = "The ThreatLens backend evaluates structural URL signals without opening the site.",
                )

                OnboardingFeatureCard(
                    symbol = ShieldSymbol.CHECK,
                    title = "Clear, honest verdicts",
                    description = "Results are categorized as Safe, Suspicious, Dangerous, or Unable to Verify.",
                )
            }

            Spacer(modifier = Modifier.height(4.dp))
        }
    }
}

@Composable
private fun OnboardingFeatureCard(
    symbol: ShieldSymbol,
    title: String,
    description: String,
) {
    ElevatedSurfaceCard(cornerRadius = 16.dp, shadowElevation = 2.dp) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            SmallIconBadge(
                symbol = symbol,
                tint = BrandTealDark,
                containerColor = BrandTealTint,
                borderColor = BrandTealBorder,
                size = 44.dp,
            )

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = TextPrimary,
                )
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSecondary,
                )
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun OnboardingPreview() {
    ThreatLensTheme {
        OnboardingScreen(onGetStarted = {})
    }
}
