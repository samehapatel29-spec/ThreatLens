package com.threatlens.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.threatlens.app.ui.ThreatLensApp
import com.threatlens.app.ui.theme.ThreatLensTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ThreatLensTheme {
                ThreatLensApp()
            }
        }
    }
}
