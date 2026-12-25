package com.threatlens.app.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Core ThreatLens White + Very Light Grey palette
val AppBackground = Color(0xFFF8FAFC)
val CardSurface = Color(0xFFFFFFFF)
val SoftSurface = Color(0xFFF1F5F9)
val BrandTeal = Color(0xFF0D9488)
val BrandTealDark = Color(0xFF0F766E)
val BrandTealTint = Color(0xFFF0FDFA)
val BrandTealBorder = Color(0xFF99F6E4)

val TextPrimary = Color(0xFF0F172A)
val TextSecondary = Color(0xFF64748B)
val BorderSubtle = Color(0xFFE2E8F0)
val ShadowTint = Color(0x140F172A)

// Semantic verdict palette (high-contrast on light surfaces)
val VerdictSafeAccent = Color(0xFF15803D)
val VerdictSafeIcon = Color(0xFF16A34A)
val VerdictSafeSurface = Color(0xFFF0FDF4)
val VerdictSafeBorder = Color(0xFFBBF7D0)

val VerdictSuspiciousAccent = Color(0xFFC2410C)
val VerdictSuspiciousIcon = Color(0xFFEA580C)
val VerdictSuspiciousSurface = Color(0xFFFFF7ED)
val VerdictSuspiciousBorder = Color(0xFFFED7AA)

val VerdictDangerousAccent = Color(0xFFB91C1C)
val VerdictDangerousIcon = Color(0xFFDC2626)
val VerdictDangerousSurface = Color(0xFFFEF2F2)
val VerdictDangerousBorder = Color(0xFFFECACA)

val VerdictUnknownAccent = Color(0xFF334155)
val VerdictUnknownIcon = Color(0xFF475569)
val VerdictUnknownSurface = Color(0xFFF1F5F9)
val VerdictUnknownBorder = Color(0xFFCBD5E1)

private val ThreatLensColorScheme = lightColorScheme(
    primary = BrandTeal,
    onPrimary = Color.White,
    primaryContainer = BrandTealTint,
    onPrimaryContainer = BrandTealDark,
    secondary = TextSecondary,
    onSecondary = Color.White,
    secondaryContainer = SoftSurface,
    onSecondaryContainer = TextPrimary,
    background = AppBackground,
    onBackground = TextPrimary,
    surface = CardSurface,
    onSurface = TextPrimary,
    surfaceVariant = SoftSurface,
    onSurfaceVariant = TextSecondary,
    outline = BorderSubtle,
    outlineVariant = BorderSubtle,
    error = VerdictDangerousIcon,
    onError = Color.White,
    errorContainer = VerdictDangerousSurface,
    onErrorContainer = VerdictDangerousAccent,
)

private val ThreatLensTypography = Typography(
    headlineLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 30.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.5).sp,
        color = TextPrimary,
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 23.sp,
        lineHeight = 29.sp,
        letterSpacing = (-0.3).sp,
        color = TextPrimary,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 19.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.2).sp,
        color = TextPrimary,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
        color = TextPrimary,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        color = TextPrimary,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 23.sp,
        color = TextPrimary,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        color = TextPrimary,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 17.sp,
        color = TextSecondary,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 18.sp,
        letterSpacing = 0.1.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.2.sp,
        color = TextSecondary,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        letterSpacing = 0.4.sp,
    ),
)

private val ThreatLensShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(22.dp),
)

@Composable
fun ThreatLensTheme(
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = ThreatLensColorScheme,
        typography = ThreatLensTypography,
        shapes = ThreatLensShapes,
        content = content,
    )
}
