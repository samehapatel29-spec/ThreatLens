package com.threatlens.app

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.mutableStateOf
import com.threatlens.app.intent.IncomingLinkRequest
import com.threatlens.app.intent.IncomingLinkSanitizer
import com.threatlens.app.ui.ThreatLensApp
import com.threatlens.app.ui.theme.ThreatLensTheme

class MainActivity : ComponentActivity() {
    private val incomingLinkState = mutableStateOf<IncomingLinkRequest?>(null)
    private var incomingLinkCounter = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(
                Color.TRANSPARENT,
                Color.TRANSPARENT,
            ),
            navigationBarStyle = SystemBarStyle.light(
                Color.TRANSPARENT,
                Color.TRANSPARENT,
            ),
        )
        setContent {
            ThreatLensTheme {
                ThreatLensApp(incomingLink = incomingLinkState.value)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val rawUrl = when (intent?.action) {
            Intent.ACTION_VIEW -> intent.data?.toString()
            Intent.ACTION_SEND -> {
                if (intent.type == "text/plain") {
                    intent.getStringExtra(Intent.EXTRA_TEXT)
                } else null
            }
            else -> null
        }

        // Malformed links, missing URLs and non-HTTP(S) schemes are ignored safely.
        val extractedUrl = IncomingLinkSanitizer.extractHttpUrl(rawUrl) ?: return
        val sanitizedUrl = IncomingLinkSanitizer.sanitizeIncomingUrl(extractedUrl)

        incomingLinkCounter += 1
        incomingLinkState.value = IncomingLinkRequest(
            url = sanitizedUrl,
            eventId = incomingLinkCounter,
        )
    }
}
