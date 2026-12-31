package com.threatlens.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.threatlens.app.ui.components.BrandHeader
import com.threatlens.app.ui.components.ElevatedSurfaceCard
import com.threatlens.app.ui.components.PrimaryCtaButton
import com.threatlens.app.ui.components.ResponsiveContentColumn
import com.threatlens.app.ui.components.ShieldSymbol
import com.threatlens.app.ui.components.SmallIconBadge
import com.threatlens.app.ui.components.StatusPill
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
import com.threatlens.app.ui.theme.VerdictDangerousAccent
import com.threatlens.app.ui.theme.VerdictDangerousBorder
import com.threatlens.app.ui.theme.VerdictDangerousIcon
import com.threatlens.app.ui.theme.VerdictDangerousSurface

@Composable
fun UrlInputScreen(
    urlText: String,
    baseUrlText: String,
    errorMessage: String?,
    onUrlChanged: (String) -> Unit,
    onBaseUrlChanged: (String) -> Unit,
    onAnalyzeClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var showServerSettings by remember { mutableStateOf(false) }
    var clipboardNotice by remember { mutableStateOf<String?>(null) }
    val clipboardManager = LocalClipboardManager.current
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    fun submitUrl() {
        clipboardNotice = null
        focusManager.clearFocus()
        keyboardController?.hide()
        onAnalyzeClick()
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = AppBackground,
    ) { innerPadding ->
        ResponsiveContentColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            BrandHeader()

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Scan a URL",
                    style = MaterialTheme.typography.headlineSmall,
                    color = TextPrimary,
                )
                Text(
                    text = "Paste a full HTTP or HTTPS link to check for phishing risks before opening it.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSecondary,
                )
            }

            // Prominent scanner card
            ElevatedSurfaceCard(cornerRadius = 20.dp, shadowElevation = 6.dp) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            SmallIconBadge(
                                symbol = ShieldSymbol.LINK,
                                tint = BrandTealDark,
                                containerColor = BrandTealTint,
                                borderColor = BrandTealBorder,
                                size = 36.dp,
                            )
                            Text(
                                text = "Website URL",
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary,
                            )
                        }

                        if (urlText.isNotEmpty()) {
                            TextButton(
                                onClick = {
                                    clipboardNotice = null
                                    onUrlChanged("")
                                },
                            ) {
                                Text(
                                    text = "Clear",
                                    color = TextSecondary,
                                    style = MaterialTheme.typography.labelMedium,
                                )
                            }
                        } else {
                            TextButton(
                                onClick = {
                                    val pasted = clipboardManager.getText()?.text.orEmpty()
                                    if (pasted.isNotEmpty()) {
                                        clipboardNotice = null
                                        onUrlChanged(pasted)
                                    } else {
                                        clipboardNotice = "Clipboard is empty."
                                    }
                                },
                            ) {
                                Text(
                                    text = "Paste",
                                    color = BrandTealDark,
                                    style = MaterialTheme.typography.labelMedium,
                                )
                            }
                        }
                    }

                    OutlinedTextField(
                        value = urlText,
                        onValueChange = {
                            clipboardNotice = null
                            onUrlChanged(it)
                        },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = {
                            Text(
                                text = "https://example.com/login",
                                color = TextSecondary,
                            )
                        },
                        singleLine = true,
                        isError = errorMessage != null,
                        shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = BrandTeal,
                            unfocusedBorderColor = BorderSubtle,
                            errorBorderColor = VerdictDangerousIcon,
                            focusedContainerColor = CardSurface,
                            unfocusedContainerColor = AppBackground,
                            errorContainerColor = VerdictDangerousSurface,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary,
                            cursorColor = BrandTeal,
                        ),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Uri,
                            imeAction = ImeAction.Done,
                        ),
                            keyboardActions = KeyboardActions(
                            onDone = { submitUrl() },
                        ),
                    )

                    val visibleError = errorMessage ?: clipboardNotice
                    if (visibleError != null) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            color = if (errorMessage != null) VerdictDangerousSurface else SoftSurface,
                            border = BorderStroke(
                                1.dp,
                                if (errorMessage != null) VerdictDangerousBorder else BorderSubtle,
                            ),
                        ) {
                            Text(
                                text = visibleError,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                                color = if (errorMessage != null) VerdictDangerousAccent else TextSecondary,
                            )
                        }
                    } else {
                        Text(
                            text = "Include http:// or https:// (up to 2,048 characters). ThreatLens will not automatically add a protocol.",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary,
                        )
                    }

                    PrimaryCtaButton(
                        text = "Scan URL",
                        onClick = { submitUrl() },
                    )
                }
            }

            // Quick safety guidance strip
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                InfoPillCard(
                    label = "Privacy",
                    value = "Link not visited",
                    modifier = Modifier.weight(1f),
                )
                InfoPillCard(
                    label = "Verdicts",
                    value = "4 risk states",
                    modifier = Modifier.weight(1f),
                )
            }

            // Redesigned collapsible Backend Server Settings card
            ElevatedSurfaceCard(cornerRadius = 18.dp, shadowElevation = 2.dp) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { showServerSettings = !showServerSettings }
                            .padding(horizontal = 18.dp, vertical = 16.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            SmallIconBadge(
                                symbol = ShieldSymbol.SERVER,
                                tint = TextSecondary,
                                containerColor = SoftSurface,
                                borderColor = BorderSubtle,
                                size = 40.dp,
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "Backend Server Settings",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = TextPrimary,
                                )
                                Text(
                                    text = baseUrlText.ifBlank { "Not configured" },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }

                        StatusPill(
                            text = if (showServerSettings) "Hide" else "Edit",
                            containerColor = SoftSurface,
                            contentColor = TextPrimary,
                            borderColor = BorderSubtle,
                        )
                    }

                    AnimatedVisibility(visible = showServerSettings) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 18.dp, end = 18.dp, bottom = 18.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            HorizontalDivider(thickness = 1.dp, color = BorderSubtle)

                            Text(
                                text = "API Base URL",
                                style = MaterialTheme.typography.labelMedium,
                                color = TextPrimary,
                            )

                            OutlinedTextField(
                                value = baseUrlText,
                                onValueChange = onBaseUrlChanged,
                                modifier = Modifier.fillMaxWidth(),
                                placeholder = {
                                    Text(
                                        text = "http://10.0.2.2:8000",
                                        color = TextSecondary,
                                    )
                                },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = BrandTeal,
                                    unfocusedBorderColor = BorderSubtle,
                                    focusedContainerColor = CardSurface,
                                    unfocusedContainerColor = AppBackground,
                                    focusedTextColor = TextPrimary,
                                    unfocusedTextColor = TextPrimary,
                                    cursorColor = BrandTeal,
                                ),
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Uri,
                                    imeAction = ImeAction.Done,
                                ),
                            )

                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                color = SoftSurface,
                                border = BorderStroke(1.dp, BorderSubtle),
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text(
                                        text = "Endpoint: POST /api/v1/analyze",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = TextPrimary,
                                    )
                                    Text(
                                        text = "Use http://10.0.2.2:8000 on the Android Emulator. On a physical phone, enter your computer's LAN IP or deployed HTTPS URL.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TextSecondary,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}

@Composable
private fun InfoPillCard(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    ElevatedSurfaceCard(
        modifier = modifier,
        cornerRadius = 14.dp,
        shadowElevation = 1.dp,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = label.uppercase(),
                style = MaterialTheme.typography.labelSmall,
                color = TextSecondary,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.titleSmall,
                color = TextPrimary,
            )
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun UrlInputPreview() {
    ThreatLensTheme {
        UrlInputScreen(
            urlText = "https://example.com/login",
            baseUrlText = "http://10.0.2.2:8000",
            errorMessage = null,
            onUrlChanged = {},
            onBaseUrlChanged = {},
            onAnalyzeClick = {},
        )
    }
}
