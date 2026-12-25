package com.threatlens.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val BrandTeal = Color(0xFF0D9488)
val BrandTealDark = Color(0xFF0F766E)
val BrandSlate = Color(0xFF0F172A)

// Semantic verdict colors
val VerdictSafeAccent = Color(0xFF0F766E)
val VerdictSafeContainer = Color(0xFFCCFBF1)
val VerdictSafeDarkContainer = Color(0xFF134E4A)

val VerdictSuspiciousAccent = Color(0xFFB45309)
val VerdictSuspiciousContainer = Color(0xFFFEF3C7)
val VerdictSuspiciousDarkContainer = Color(0xFF78350F)

val VerdictDangerousAccent = Color(0xFFB91C1C)
val VerdictDangerousContainer = Color(0xFFFEE2E2)
val VerdictDangerousDarkContainer = Color(0xFF7F1D1D)

val VerdictUnknownAccent = Color(0xFF475569)
val VerdictUnknownContainer = Color(0xFFE2E8F0)
val VerdictUnknownDarkContainer = Color(0xFF334155)

private val LightColors = lightColorScheme(
    primary = BrandTeal,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCCFBF1),
    onPrimaryContainer = Color(0xFF042F2E),
    secondary = Color(0xFF334155),
    onSecondary = Color.White,
    background = Color(0xFFF8FAFC),
    onBackground = BrandSlate,
    surface = Color.White,
    onSurface = BrandSlate,
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    error = VerdictDangerousAccent,
    onError = Color.White,
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF2DD4BF),
    onPrimary = Color(0xFF042F2E),
    primaryContainer = Color(0xFF115E59),
    onPrimaryContainer = Color(0xFFCCFBF1),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    background = Color(0xFF0B1120),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF111827),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF1E293B),
    onSurfaceVariant = Color(0xFFCBD5E1),
    outline = Color(0xFF334155),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A),
)

@Composable
fun ThreatLensTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) DarkColors else LightColors

    MaterialTheme(
        colorScheme = colorScheme,
        content = content,
    )
}
