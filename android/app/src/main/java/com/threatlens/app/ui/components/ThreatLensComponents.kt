package com.threatlens.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.threatlens.app.model.Reason
import com.threatlens.app.model.Verdict
import com.threatlens.app.ui.theme.BorderSubtle
import com.threatlens.app.ui.theme.BrandTeal
import com.threatlens.app.ui.theme.BrandTealBorder
import com.threatlens.app.ui.theme.BrandTealDark
import com.threatlens.app.ui.theme.BrandTealTint
import com.threatlens.app.ui.theme.CardSurface
import com.threatlens.app.ui.theme.ShadowTint
import com.threatlens.app.ui.theme.SoftSurface
import com.threatlens.app.ui.theme.TextPrimary
import com.threatlens.app.ui.theme.TextSecondary

/**
 * Responsive centered container so layouts stay crisp on phones, foldables, and tablets.
 */
@Composable
fun ResponsiveContentColumn(
    modifier: Modifier = Modifier,
    verticalArrangement: Arrangement.Vertical = Arrangement.Top,
    horizontalAlignment: Alignment.Horizontal = Alignment.Start,
    content: @Composable ColumnScope.() -> Unit,
) {
    Box(
        modifier = modifier.fillMaxWidth(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 560.dp),
            verticalArrangement = verticalArrangement,
            horizontalAlignment = horizontalAlignment,
            content = content,
        )
    }
}

/**
 * Premium white card with subtle #E2E8F0 border and soft slate shadow.
 */
@Composable
fun ElevatedSurfaceCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 18.dp,
    borderColor: Color = BorderSubtle,
    containerColor: Color = CardSurface,
    shadowElevation: Dp = 4.dp,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(cornerRadius)
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .shadow(
                elevation = shadowElevation,
                shape = shape,
                ambientColor = ShadowTint,
                spotColor = ShadowTint,
            ),
        shape = shape,
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
        content = content,
    )
}

@Composable
fun BrandHeader(
    modifier: Modifier = Modifier,
    showStatusPill: Boolean = true,
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ThreatLensShieldBadge(
                symbol = ShieldSymbol.LENS,
                backgroundColor = BrandTeal,
                symbolColor = Color.White,
                haloColor = BrandTealTint,
                size = 44.dp,
            )
            Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(
                    text = "ThreatLens",
                    style = MaterialTheme.typography.titleLarge,
                    color = TextPrimary,
                )
                Text(
                    text = "Phishing URL Protection",
                    style = MaterialTheme.typography.labelMedium,
                    color = TextSecondary,
                )
            }
        }

        if (showStatusPill) {
            StatusPill(
                text = "Link Scanner",
                containerColor = BrandTealTint,
                contentColor = BrandTealDark,
                borderColor = BrandTealBorder,
                dotColor = BrandTeal,
            )
        }
    }
}

@Composable
fun StatusPill(
    text: String,
    containerColor: Color,
    contentColor: Color,
    borderColor: Color,
    modifier: Modifier = Modifier,
    dotColor: Color? = null,
) {
    Surface(
        modifier = modifier,
        shape = CircleShape,
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (dotColor != null) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .background(color = dotColor, shape = CircleShape),
                )
            }
            Text(
                text = text,
                style = MaterialTheme.typography.labelSmall,
                color = contentColor,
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
    LINK,
    LOCK,
    SERVER,
}

@Composable
fun ThreatLensShieldBadge(
    symbol: ShieldSymbol,
    backgroundColor: Color,
    symbolColor: Color,
    size: Dp = 84.dp,
    haloColor: Color? = null,
    contentDescriptionText: String? = null,
    modifier: Modifier = Modifier,
) {
    val outerSize = if (haloColor != null) size + 16.dp else size
    val semanticsModifier = if (contentDescriptionText != null) {
        modifier.semantics { contentDescription = contentDescriptionText }
    } else {
        modifier
    }
    Box(
        modifier = semanticsModifier.size(outerSize),
        contentAlignment = Alignment.Center,
    ) {
        if (haloColor != null) {
            Box(
                modifier = Modifier
                    .size(outerSize)
                    .background(color = haloColor, shape = CircleShape),
            )
        }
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
                width = w * 0.078f,
                cap = StrokeCap.Round,
                join = StrokeJoin.Round,
            )

            when (symbol) {
                ShieldSymbol.LENS -> {
                    val center = Offset(w * 0.47f, h * 0.45f)
                    drawCircle(
                        color = symbolColor,
                        radius = w * 0.135f,
                        center = center,
                        style = stroke,
                    )
                    drawLine(
                        color = symbolColor,
                        start = Offset(w * 0.57f, h * 0.55f),
                        end = Offset(w * 0.67f, h * 0.65f),
                        strokeWidth = w * 0.078f,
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
                        radius = w * 0.046f,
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
                        radius = w * 0.046f,
                        center = Offset(w * 0.50f, h * 0.69f),
                    )
                }

                ShieldSymbol.LINK,
                ShieldSymbol.LOCK,
                ShieldSymbol.SERVER,
                -> Unit
            }
        }
    }
}

/**
 * Compact crisp geometric icon inside a soft rounded container (zero external icon deps).
 */
@Composable
fun SmallIconBadge(
    symbol: ShieldSymbol,
    tint: Color,
    containerColor: Color,
    borderColor: Color = BorderSubtle,
    size: Dp = 40.dp,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier.size(size),
        shape = RoundedCornerShape(12.dp),
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Canvas(modifier = Modifier.size(size * 0.52f)) {
                val w = this.size.width
                val h = this.size.height
                val stroke = Stroke(
                    width = w * 0.11f,
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round,
                )
                when (symbol) {
                    ShieldSymbol.LINK -> {
                        drawLine(
                            color = tint,
                            start = Offset(w * 0.22f, h * 0.65f),
                            end = Offset(w * 0.48f, h * 0.39f),
                            strokeWidth = stroke.width,
                            cap = StrokeCap.Round,
                        )
                        drawLine(
                            color = tint,
                            start = Offset(w * 0.52f, h * 0.61f),
                            end = Offset(w * 0.78f, h * 0.35f),
                            strokeWidth = stroke.width,
                            cap = StrokeCap.Round,
                        )
                        drawCircle(
                            color = tint,
                            radius = w * 0.18f,
                            center = Offset(w * 0.30f, h * 0.68f),
                            style = stroke,
                        )
                        drawCircle(
                            color = tint,
                            radius = w * 0.18f,
                            center = Offset(w * 0.70f, h * 0.32f),
                            style = stroke,
                        )
                    }

                    ShieldSymbol.LOCK -> {
                        val shackle = Path().apply {
                            moveTo(w * 0.30f, h * 0.46f)
                            lineTo(w * 0.30f, h * 0.30f)
                            cubicTo(w * 0.30f, h * 0.10f, w * 0.70f, h * 0.10f, w * 0.70f, h * 0.30f)
                            lineTo(w * 0.70f, h * 0.46f)
                        }
                        drawPath(shackle, color = tint, style = stroke)
                        val body = Path().apply {
                            moveTo(w * 0.18f, h * 0.46f)
                            lineTo(w * 0.82f, h * 0.46f)
                            lineTo(w * 0.82f, h * 0.88f)
                            lineTo(w * 0.18f, h * 0.88f)
                            close()
                        }
                        drawPath(body, color = tint, style = stroke)
                    }

                    ShieldSymbol.SERVER -> {
                        val topBox = Path().apply {
                            moveTo(w * 0.14f, h * 0.18f)
                            lineTo(w * 0.86f, h * 0.18f)
                            lineTo(w * 0.86f, h * 0.46f)
                            lineTo(w * 0.14f, h * 0.46f)
                            close()
                        }
                        val bottomBox = Path().apply {
                            moveTo(w * 0.14f, h * 0.56f)
                            lineTo(w * 0.86f, h * 0.56f)
                            lineTo(w * 0.86f, h * 0.84f)
                            lineTo(w * 0.14f, h * 0.84f)
                            close()
                        }
                        drawPath(topBox, color = tint, style = stroke)
                        drawPath(bottomBox, color = tint, style = stroke)
                        drawCircle(color = tint, radius = w * 0.055f, center = Offset(w * 0.30f, h * 0.32f))
                        drawCircle(color = tint, radius = w * 0.055f, center = Offset(w * 0.30f, h * 0.70f))
                    }

                    ShieldSymbol.LENS -> {
                        drawCircle(
                            color = tint,
                            radius = w * 0.28f,
                            center = Offset(w * 0.42f, h * 0.42f),
                            style = stroke,
                        )
                        drawLine(
                            color = tint,
                            start = Offset(w * 0.63f, h * 0.63f),
                            end = Offset(w * 0.86f, h * 0.86f),
                            strokeWidth = stroke.width,
                            cap = StrokeCap.Round,
                        )
                    }

                    ShieldSymbol.CHECK -> {
                        val path = Path().apply {
                            moveTo(w * 0.18f, h * 0.52f)
                            lineTo(w * 0.40f, h * 0.74f)
                            lineTo(w * 0.84f, h * 0.28f)
                        }
                        drawPath(path, color = tint, style = stroke)
                    }

                    ShieldSymbol.WARNING -> {
                        drawLine(
                            color = tint,
                            start = Offset(w * 0.50f, h * 0.20f),
                            end = Offset(w * 0.50f, h * 0.58f),
                            strokeWidth = stroke.width,
                            cap = StrokeCap.Round,
                        )
                        drawCircle(color = tint, radius = w * 0.075f, center = Offset(w * 0.50f, h * 0.80f))
                    }

                    ShieldSymbol.CROSS -> {
                        drawLine(
                            color = tint,
                            start = Offset(w * 0.24f, h * 0.24f),
                            end = Offset(w * 0.76f, h * 0.76f),
                            strokeWidth = stroke.width,
                            cap = StrokeCap.Round,
                        )
                        drawLine(
                            color = tint,
                            start = Offset(w * 0.76f, h * 0.24f),
                            end = Offset(w * 0.24f, h * 0.76f),
                            strokeWidth = stroke.width,
                            cap = StrokeCap.Round,
                        )
                    }

                    ShieldSymbol.QUESTION -> {
                        val q = Path().apply {
                            moveTo(w * 0.30f, h * 0.30f)
                            cubicTo(w * 0.30f, h * 0.12f, w * 0.70f, h * 0.12f, w * 0.70f, h * 0.32f)
                            cubicTo(w * 0.70f, h * 0.46f, w * 0.50f, h * 0.48f, w * 0.50f, h * 0.62f)
                        }
                        drawPath(q, color = tint, style = stroke)
                        drawCircle(color = tint, radius = w * 0.075f, center = Offset(w * 0.50f, h * 0.82f))
                    }
                }
            }
        }
    }
}

@Composable
fun ReasonCard(
    reason: Reason,
    accentColor: Color,
    badgeBackground: Color,
    badgeBorder: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SoftSurface,
        border = BorderStroke(1.dp, BorderSubtle),
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                modifier = Modifier
                    .width(4.dp)
                    .height(38.dp)
                    .background(color = accentColor, shape = RoundedCornerShape(4.dp)),
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = badgeBackground,
                    border = BorderStroke(1.dp, badgeBorder),
                ) {
                    Text(
                        text = reason.code,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = accentColor,
                    )
                }
                Text(
                    text = reason.label,
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextPrimary,
                )
            }
        }
    }
}

@Composable
fun InfoRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    showDivider: Boolean = false,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary,
            )
            Spacer(modifier = Modifier.width(12.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (showDivider) {
            HorizontalDivider(thickness = 1.dp, color = BorderSubtle)
        }
    }
}

@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    ElevatedSurfaceCard(modifier = modifier) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = TextPrimary,
                )
                if (trailing != null) {
                    trailing()
                }
            }
            Spacer(modifier = Modifier.height(12.dp))
            content()
        }
    }
}

@Composable
fun PrimaryCtaButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    containerColor: Color = BrandTeal,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .height(54.dp),
        shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = containerColor,
            contentColor = Color.White,
        ),
        elevation = ButtonDefaults.buttonElevation(
            defaultElevation = 1.dp,
            pressedElevation = 0.dp,
        ),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
fun SecondaryOutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    contentColor: Color = TextPrimary,
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier
            .fillMaxWidth()
            .height(52.dp),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, BorderSubtle),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = CardSurface,
            contentColor = contentColor,
        ),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

fun verdictSymbol(verdict: Verdict): ShieldSymbol = when (verdict) {
    Verdict.NO_THREAT_DETECTED -> ShieldSymbol.CHECK
    Verdict.SUSPICIOUS -> ShieldSymbol.WARNING
    Verdict.DANGEROUS -> ShieldSymbol.CROSS
    Verdict.UNKNOWN -> ShieldSymbol.QUESTION
}
