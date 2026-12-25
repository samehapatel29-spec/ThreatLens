package com.threatlens.app.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.threatlens.app.model.Reason
import com.threatlens.app.model.Verdict

@Composable
fun BrandHeader(
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        ThreatLensShieldBadge(
            symbol = ShieldSymbol.LENS,
            backgroundColor = MaterialTheme.colorScheme.primary,
            symbolColor = MaterialTheme.colorScheme.onPrimary,
            size = 44.dp,
        )
        Column {
            Text(
                text = "ThreatLens",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onBackground,
            )
            Text(
                text = "Phishing URL Detection",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

enum class ShieldSymbol {
    LENS,
    CHECK,
    WARNING,
    CROSS,
    QUESTION,
}

@Composable
fun ThreatLensShieldBadge(
    symbol: ShieldSymbol,
    backgroundColor: Color,
    symbolColor: Color,
    size: Dp = 84.dp,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(size)) {
            val w = this.size.width
            val h = this.size.height

            val shieldPath = Path().apply {
                moveTo(w * 0.50f, h * 0.08f)
                lineTo(w * 0.86f, h * 0.22f)
                lineTo(w * 0.86f, h * 0.50f)
                cubicTo(w * 0.86f, h * 0.72f, w * 0.69f, h * 0.86f, w * 0.50f, h * 0.93f)
                cubicTo(w * 0.31f, h * 0.86f, w * 0.14f, h * 0.72f, w * 0.14f, h * 0.50f)
                lineTo(w * 0.14f, h * 0.22f)
                close()
            }
            drawPath(path = shieldPath, color = backgroundColor)

            val stroke = Stroke(
                width = w * 0.08f,
                cap = StrokeCap.Round,
                join = StrokeJoin.Round,
            )

            when (symbol) {
                ShieldSymbol.LENS -> {
                    val center = Offset(w * 0.48f, h * 0.46f)
                    drawCircle(
                        color = symbolColor,
                        radius = w * 0.14f,
                        center = center,
                        style = stroke,
                    )
                    drawLine(
                        color = symbolColor,
                        start = Offset(w * 0.58f, h * 0.56f),
                        end = Offset(w * 0.68f, h * 0.66f),
                        strokeWidth = w * 0.08f,
                        cap = StrokeCap.Round,
                    )
                }

                ShieldSymbol.CHECK -> {
                    val checkPath = Path().apply {
                        moveTo(w * 0.34f, h * 0.51f)
                        lineTo(w * 0.45f, h * 0.62f)
                        lineTo(w * 0.67f, h * 0.39f)
                    }
                    drawPath(path = checkPath, color = symbolColor, style = stroke)
                }

                ShieldSymbol.WARNING -> {
                    drawLine(
                        color = symbolColor,
                        start = Offset(w * 0.50f, h * 0.32f),
                        end = Offset(w * 0.50f, h * 0.55f),
                        strokeWidth = w * 0.085f,
                        cap = StrokeCap.Round,
                    )
                    drawCircle(
                        color = symbolColor,
                        radius = w * 0.048f,
                        center = Offset(w * 0.50f, h * 0.68f),
                    )
                }

                ShieldSymbol.CROSS -> {
                    drawLine(
                        color = symbolColor,
                        start = Offset(w * 0.37f, h * 0.38f),
                        end = Offset(w * 0.63f, h * 0.64f),
                        strokeWidth = w * 0.08f,
                        cap = StrokeCap.Round,
                    )
                    drawLine(
                        color = symbolColor,
                        start = Offset(w * 0.63f, h * 0.38f),
                        end = Offset(w * 0.37f, h * 0.64f),
                        strokeWidth = w * 0.08f,
                        cap = StrokeCap.Round,
                    )
                }

                ShieldSymbol.QUESTION -> {
                    val qPath = Path().apply {
                        moveTo(w * 0.39f, h * 0.39f)
                        cubicTo(w * 0.39f, h * 0.27f, w * 0.61f, h * 0.27f, w * 0.61f, h * 0.40f)
                        cubicTo(w * 0.61f, h * 0.48f, w * 0.50f, h * 0.49f, w * 0.50f, h * 0.57f)
                    }
                    drawPath(path = qPath, color = symbolColor, style = stroke)
                    drawCircle(
                        color = symbolColor,
                        radius = w * 0.048f,
                        center = Offset(w * 0.50f, h * 0.69f),
                    )
                }
            }
        }
    }
}

@Composable
fun ReasonCard(
    reason: Reason,
    accentColor: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = reason.code,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = accentColor,
            )
            Text(
                text = reason.label,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}

@Composable
fun InfoRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface,
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(modifier = Modifier.height(10.dp))
            content()
        }
    }
}

fun verdictSymbol(verdict: Verdict): ShieldSymbol = when (verdict) {
    Verdict.NO_THREAT_DETECTED -> ShieldSymbol.CHECK
    Verdict.SUSPICIOUS -> ShieldSymbol.WARNING
    Verdict.DANGEROUS -> ShieldSymbol.CROSS
    Verdict.UNKNOWN -> ShieldSymbol.QUESTION
}
