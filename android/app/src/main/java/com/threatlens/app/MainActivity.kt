package com.threatlens.app

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.mutableStateOf
import com.threatlens.app.ui.ThreatLensApp
import com.threatlens.app.ui.theme.ThreatLensTheme

class MainActivity : ComponentActivity() {
    private val sharedUrlState = mutableStateOf<String?>(null)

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
                ThreatLensApp(sharedUrl = sharedUrlState.value)
            }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: android.content.Intent?) {
        
        val rawUrl = when (intent?.action) {
            android.content.Intent.ACTION_VIEW -> intent.data?.toString()
            android.content.Intent.ACTION_SEND -> {
                if (intent.type == "text/plain") {
                    intent.getStringExtra(android.content.Intent.EXTRA_TEXT)
                } else null
            }
            else -> null
        }

        val extractedUrl = extractHttpUrl(rawUrl)
        if (extractedUrl != null) {
            sharedUrlState.value = removeTrackingParams(extractedUrl)
        }
    }
private fun extractHttpUrl(text: String?): String? {
        if (text.isNullOrBlank()) return null
        val match = Regex("""https?://[^\s<>"]+""", RegexOption.IGNORE_CASE).find(text)
        return match?.value?.trimEnd('.', ',', ')', ']', ';', '"', '\'')
    }
    private fun removeTrackingParams(url: String): String {
        return try {
            val uri = android.net.Uri.parse(url)
            if (uri.queryParameterNames.isEmpty()) return url

            val blockedParams = setOf(
                "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
                "fbclid", "gclid", "igshid", "si", "ref"
            )
            val builder = uri.buildUpon().clearQuery()
            for (name in uri.queryParameterNames) {
                if (name.lowercase() !in blockedParams) {
                    uri.getQueryParameters(name).forEach { value ->
                        builder.appendQueryParameter(name, value)
                    }
                }
            }
            builder.build().toString()
        } catch (e: Exception) {
            url
        }
    }

    fun openInBrowser(context: android.content.Context, url: String) {
        val intent = android.content.Intent(
            android.content.Intent.ACTION_VIEW,
            android.net.Uri.parse(url)
        )
        val myPackage = context.packageName
        val browser = context.packageManager
            .queryIntentActivities(intent, 0)
            .firstOrNull { it.activityInfo.packageName != myPackage }

        if (browser != null) {
            intent.setPackage(browser.activityInfo.packageName)
            context.startActivity(intent)
        }
    }
}
