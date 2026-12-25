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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.threatlens.app.ui.components.BrandHeader
import com.threatlens.app.ui.components.ElevatedSurfaceCard
import com.threatlens.app.ui.components.ResponsiveContentColumn
import com.threatlens.app.ui.components.SecondaryOutlineButton
import com.threatlens.app.ui.components.ShieldSymbol
import com.threatlens.app.ui.components.StatusPill
import com.threatlens.app.ui.components.ThreatLensShieldBadge
import com.threatlens.app.ui.theme.AppBackground
import com.threatlens.app.ui.theme.BorderSubtle
import com.threatlens.app.ui.theme.BrandTeal
import com.threatlens.app.ui.theme.BrandTealBorder
import com.threatlens.app.ui.theme.BrandTealDark
import com.threatlens.app.ui.theme.BrandTealTint
import com.threatlens.app.ui.theme.CardSurface
import com.threatlens.app.ui.theme.SoftSurface
import com.threatlens.app.ui.theme.TextPrimary
import com.threatlens.app.ui.theme.TextSecondary
import com.threatlens.app.ui.theme.ThreatLensTheme

@Composable
fun LoadingScreen(
    submittedUrl: String,
    onCancel: () -> Unit,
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
                        SecondaryOutlineButton(
                            text = "Cancel",
                            onClick = onCancel,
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
            verticalArrangement = Arrangement.spacedBy(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            BrandHeader(showStatusPill = false)

            ElevatedSurfaceCard(cornerRadius = 22.dp, shadowElevation = 6.dp) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 34.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    Box(
                        modifier = Modifier.size(96.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(96.dp),
                            strokeWidth = 4.dp,
                            color = BrandTeal,
                            trackColor = BrandTealTint,
                        )
                        ThreatLensShieldBadge(
                            symbol = ShieldSymbol.LENS,
                            backgroundColor = BrandTeal,
                            symbolColor = Color.White,
                            size = 56.dp,
                        )
                    }

                    StatusPill(
                        text = "SCAN IN PROGRESS",
                        containerColor = BrandTealTint,
                        contentColor = BrandTealDark,
                        borderColor = BrandTealBorder,
                        dotColor = BrandTeal,
                    )

                    Text(
                        text = "Analyzing URL...",
                        style = MaterialTheme.typography.headlineSmall,
                        color = TextPrimary,
                        textAlign = TextAlign.Center,
                    )

                    Text(
                        text = "Evaluating URL structure and risk indicators with the ThreatLens backend. This usually takes only a moment.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary,
                        textAlign = TextAlign.Center,
                    )

                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = SoftSurface,
                        border = BorderStroke(1.dp, BorderSubtle),
                    ) {
                        Text(
                            text = submittedUrl,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }

            ElevatedSurfaceCard(cornerRadius = 16.dp, shadowElevation = 2.dp) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(
                        text = "WHAT WE CHECK",
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSecondary,
                    )
                    LoadingCheckStep("Validating URL format and protocol")
                    LoadingCheckStep("Sending link metadata to ThreatLens API")
                    LoadingCheckStep("Waiting for verified risk verdict")
                }
            }

            Spacer(modifier = Modifier.height(4.dp))
        }
    }
}

@Composable
private fun LoadingCheckStep(text: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .background(color = BrandTeal, shape = CircleShape),
        )
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = TextPrimary,
        )
    }
}

@Preview(showBackground = true)
@Composable
private fun LoadingPreview() {
    ThreatLensTheme {
        LoadingScreen(
            submittedUrl = "https://example.com/login",
            onCancel = {},
        )
    }
}
