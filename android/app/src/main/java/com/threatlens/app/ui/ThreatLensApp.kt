package com.threatlens.app.ui

import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.threatlens.app.BuildConfig
import com.threatlens.app.model.AnalysisOutcome
import com.threatlens.app.model.AnalysisResponse
import com.threatlens.app.network.ThreatLensApiClient
import com.threatlens.app.network.UrlInputValidator
import com.threatlens.app.ui.screens.LoadingScreen
import com.threatlens.app.ui.screens.OnboardingScreen
import com.threatlens.app.ui.screens.UrlInputScreen
import com.threatlens.app.ui.screens.VerdictScreen
import java.util.concurrent.Executors

private sealed interface AppScreen {
    data object Onboarding : AppScreen
    data object UrlInput : AppScreen
    data class Loading(val submittedUrl: String) : AppScreen
    data class Result(val submittedUrl: String, val response: AnalysisResponse) : AppScreen
}

@Composable
fun ThreatLensApp() {
    var currentScreen by remember { mutableStateOf<AppScreen>(AppScreen.Onboarding) }
    var urlText by remember { mutableStateOf("") }
    var baseUrlText by remember { mutableStateOf(BuildConfig.THREATLENS_API_BASE_URL) }
    var inputError by remember { mutableStateOf<String?>(null) }
    var activeRequestId by remember { mutableIntStateOf(0) }

    val apiClient = remember {
        ThreatLensApiClient(clientVersion = BuildConfig.VERSION_NAME)
    }
    val executor = remember { Executors.newSingleThreadExecutor() }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    DisposableEffect(Unit) {
        onDispose {
            activeRequestId += 1
            mainHandler.removeCallbacksAndMessages(null)
            executor.shutdownNow()
        }
    }

    fun startAnalysis(urlToCheck: String) {
        // Prevent duplicate in-flight requests from repeated taps.
        if (currentScreen is AppScreen.Loading) return

        val urlValidationError = UrlInputValidator.validateSubmittedUrl(urlToCheck)
        if (urlValidationError != null) {
            inputError = urlValidationError
            currentScreen = AppScreen.UrlInput
            return
        }

        val (_, baseUrlError) = UrlInputValidator.validateBaseUrl(baseUrlText)
        if (baseUrlError != null) {
            inputError = baseUrlError
            currentScreen = AppScreen.UrlInput
            return
        }

        urlText = urlToCheck
        inputError = null
        val requestToken = activeRequestId + 1
        activeRequestId = requestToken
        currentScreen = AppScreen.Loading(submittedUrl = urlToCheck)

        val configuredBase = baseUrlText
        executor.execute {
            val outcome = apiClient.analyzeUrl(
                baseUrl = configuredBase,
                submittedUrl = urlToCheck,
            )
            mainHandler.post {
                if (activeRequestId != requestToken) return@post
                when (outcome) {
                    is AnalysisOutcome.Result -> {
                        currentScreen = AppScreen.Result(
                            submittedUrl = urlToCheck,
                            response = outcome.response,
                        )
                    }

                    is AnalysisOutcome.InputError -> {
                        inputError = outcome.message
                        currentScreen = AppScreen.UrlInput
                    }
                }
            }
        }
    }

    when (val screen = currentScreen) {
        AppScreen.Onboarding -> {
            OnboardingScreen(
                onGetStarted = {
                    currentScreen = AppScreen.UrlInput
                },
            )
        }

        AppScreen.UrlInput -> {
            UrlInputScreen(
                urlText = urlText,
                baseUrlText = baseUrlText,
                errorMessage = inputError,
                onUrlChanged = {
                    urlText = it
                    if (inputError != null) inputError = null
                },
                onBaseUrlChanged = {
                    baseUrlText = it
                    if (inputError != null) inputError = null
                },
                onAnalyzeClick = {
                    startAnalysis(urlText)
                },
            )
        }

        is AppScreen.Loading -> {
            LoadingScreen(
                submittedUrl = screen.submittedUrl,
                onCancel = {
                    activeRequestId += 1
                    currentScreen = AppScreen.UrlInput
                },
            )
        }

        is AppScreen.Result -> {
            VerdictScreen(
                submittedUrl = screen.submittedUrl,
                response = screen.response,
                onCheckAnother = {
                    inputError = null
                    currentScreen = AppScreen.UrlInput
                },
                onRetry = {
                    startAnalysis(screen.submittedUrl)
                },
            )
        }
    }
}
