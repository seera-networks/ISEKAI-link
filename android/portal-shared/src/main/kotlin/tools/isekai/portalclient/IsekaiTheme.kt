package tools.isekai.portalclient

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.dp

/*
 * The ISEKAI look, prototype: deep navy, teal accent, glass panels. Colours
 * are the ones the ISEKAI decks use (teal #52A095, mint #8FE3D6, navy
 * #0F1A24, text #EDF1F3 / #AFBEC9 / #7F929F).
 */

object IsekaiColors {
    val Navy = Color(0xFF0F1A24)
    val NavyDeep = Color(0xFF0A131A)
    val NavyLift = Color(0xFF17363C)
    val Teal = Color(0xFF52A095)
    val Mint = Color(0xFF8FE3D6)
    val Text = Color(0xFFEDF1F3)
    val TextMuted = Color(0xFFAFBEC9)
    val TextFaint = Color(0xFF7F929F)
    val Ok = Color(0xFF6FD08C)
    val Pending = Color(0xFFF2C14E)
}

private val scheme = darkColorScheme(
    primary = IsekaiColors.Teal,
    onPrimary = IsekaiColors.NavyDeep,
    primaryContainer = Color(0xFF1E4A4A),
    onPrimaryContainer = IsekaiColors.Mint,
    secondary = IsekaiColors.Mint,
    onSecondary = IsekaiColors.NavyDeep,
    secondaryContainer = Color(0xFF1E4A4A),
    onSecondaryContainer = IsekaiColors.Mint,
    background = IsekaiColors.Navy,
    onBackground = IsekaiColors.Text,
    surface = IsekaiColors.Navy,
    onSurface = IsekaiColors.Text,
    surfaceVariant = Color(0xFF1A2C36),
    onSurfaceVariant = IsekaiColors.TextMuted,
    surfaceContainerLowest = IsekaiColors.NavyDeep,
    surfaceContainerLow = Color(0xFF122029),
    surfaceContainer = Color(0xFF15262F),
    surfaceContainerHigh = Color(0xFF1A2E37),
    surfaceContainerHighest = Color(0xFF213840),
    outline = IsekaiColors.TextFaint,
    outlineVariant = Color(0xFF2C434C),
    error = Color(0xFFFF8A80),
    onError = IsekaiColors.NavyDeep,
)

@Composable
fun IsekaiTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = scheme, content = content)
}

/** The window background: navy, lifted toward teal at the top left. */
fun Modifier.isekaiBackground(): Modifier = drawBehind {
    drawRect(IsekaiColors.NavyDeep)
    drawRect(
        Brush.radialGradient(
            0f to IsekaiColors.NavyLift,
            0.5f to IsekaiColors.Navy,
            1f to IsekaiColors.NavyDeep,
            center = Offset(size.width * 0.18f, 0f),
            radius = size.height * 0.9f,
        ),
    )
}

/**
 * A glass panel: translucent teal over the background, a bright top-left
 * edge fading out, and a soft teal glow. [strong] is for the one panel a
 * screen is about.
 */
fun Modifier.glass(
    shape: Shape = RoundedCornerShape(16.dp),
    strong: Boolean = false,
): Modifier = this
    .shadow(
        elevation = if (strong) 14.dp else 6.dp,
        shape = shape,
        ambientColor = IsekaiColors.Teal,
        spotColor = IsekaiColors.Teal,
    )
    .clip(shape)
    .background(
        Brush.linearGradient(
            0f to Color(if (strong) 0x61AAFAEB else 0x4296F0DE),
            0.4f to Color(if (strong) 0x94286064 else 0x80244E56),
            1f to Color(0xF00C1E24),
        ),
    )
    .border(
        1.dp,
        Brush.linearGradient(
            0f to Color(if (strong) 0xF296F0DE else 0xB38CE1D2),
            1f to Color(0x388CE1D2),
        ),
        shape,
    )

/** A chat bubble for the person's own messages: solid-ish teal glass. */
fun Modifier.ownBubble(shape: Shape): Modifier = this
    .clip(shape)
    .background(
        Brush.linearGradient(
            0f to Color(0xE65FB3A6),
            1f to Color(0xD9367F77),
        ),
    )
    .border(1.dp, Color(0x99C8F5EC), shape)
