
package com.threatlens.app

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.threatlens.app.ui.ThreatLensApp
import com.threatlens.app.ui.theme.ThreatLensTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val incomingUrl = intent?.data?.toString()
        if (incomingUrl != null) {
            android.util.Log.d("ThreatLens", "Received URL: $incomingUrl")
        }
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
                ThreatLensApp()
            }
        }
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