package com.threatlens.app.ui

import android.os.Handler
import android.os.Looper
import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.threatlens.app.BuildConfig
import com.threatlens.app.model.AnalysisOutcome
import com.threatlens.app.model.AnalysisResponse
import com.threatlens.app.network.AnalysisRequestCoordinator
import com.threatlens.app.network.ThreatLensApiClient
import com.threatlens.app.network.UrlInputValidator
import com.threatlens.app.ui.screens.LoadingScreen
import com.threatlens.app.ui.screens.OnboardingScreen
import com.threatlens.app.ui.screens.UrlInputScreen
import com.threatlens.app.ui.screens.VerdictScreen
import androidx.compose.ui.platform.LocalContext


private sealed interface AppScreen {
    data object Onboarding : AppScreen
    data object UrlInput : AppScreen
    data class Loading(val submittedUrl: String) : AppScreen
    data class Result(val submittedUrl: String, val response: AnalysisResponse) : AppScreen
}

@Composable
fun ThreatLensApp(sharedUrl: String? = null) {
    val context = LocalContext.current
    var currentScreen by remember { mutableStateOf<AppScreen>(AppScreen.Onboarding) }
    var urlText by remember { mutableStateOf("") }
    var baseUrlText by remember { mutableStateOf(BuildConfig.THREATLENS_API_BASE_URL) }
    var inputError by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(sharedUrl) {
        if (!sharedUrl.isNullOrBlank()) {
            urlText = sharedUrl
            inputError = null
            currentScreen = AppScreen.UrlInput
        }
    }

    val apiClient = remember {
        ThreatLensApiClient(clientVersion = BuildConfig.VERSION_NAME)
    }
    val coordinator = remember { AnalysisRequestCoordinator() }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    DisposableEffect(Unit) {
        onDispose {
            mainHandler.removeCallbacksAndMessages(null)
            coordinator.dispose()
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
        currentScreen = AppScreen.Loading(submittedUrl = urlToCheck)

        val configuredBase = baseUrlText
        val submitted = coordinator.submit(
            execute = { callHandle ->
                apiClient.analyzeUrl(
                    baseUrl = configuredBase,
                    submittedUrl = urlToCheck,
                    callHandle = callHandle,
                )
            },
            deliver = { requestToken, outcome ->
                mainHandler.post {
                    // Re-check token on main thread to eliminate post-to-run races.
                    if (!coordinator.isCurrent(requestToken)) return@post
                    when (outcome) {
                        AnalysisOutcome.Cancelled -> Unit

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
            },
        )

        if (!submitted) {
            inputError = "Scanner is busy cancelling a previous request. Please try again."
            currentScreen = AppScreen.UrlInput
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
            BackHandler {
                coordinator.cancelActive()
                currentScreen = AppScreen.UrlInput
            }
            LoadingScreen(
                submittedUrl = screen.submittedUrl,
                onCancel = {
                    coordinator.cancelActive()
                    currentScreen = AppScreen.UrlInput
                },
            )
        }

        is AppScreen.Result -> {
            BackHandler {
                inputError = null
                currentScreen = AppScreen.UrlInput
            }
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
                onOpenInBrowser = {
                            val browserIntent = android.content.Intent(
                                android.content.Intent.ACTION_VIEW,
                                android.net.Uri.parse(screen.submittedUrl),
                            )
                            context.startActivity(browserIntent)
                        },
            )
        }
    }
}
