// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import java.io.File
import java.io.RandomAccessFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        // Status bar icons follow the theme too.
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val dpibreak = Dpibreak(this)
        val settings = Settings(this)
        setContent {
            val colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
            MaterialTheme(colorScheme = colors) { App(dpibreak, settings) }
        }
    }
}

@Composable
private fun App(dpibreak: Dpibreak, settings: Settings) {
    var screen by rememberSaveable { mutableStateOf(Screen.MAIN) }

    // Slide in from the right going in, and back out to the right.
    AnimatedContent(
        targetState = screen,
        transitionSpec = {
            val forward = targetState > initialState
            slideInHorizontally { if (forward) it else -it } togetherWith
                slideOutHorizontally { if (forward) -it else it }
        },
    ) { shown ->
        when (shown) {
            Screen.MAIN -> MainScreen(dpibreak, settings, onShowAbout = { screen = Screen.ABOUT })
            Screen.ABOUT -> {
                BackHandler { screen = Screen.MAIN }
                AboutScreen(onShowLog = { screen = Screen.LOG }, onBack = { screen = Screen.MAIN })
            }
            Screen.LOG -> {
                BackHandler { screen = Screen.ABOUT }
                LogScreen(dpibreak.logFile, onBack = { screen = Screen.ABOUT })
            }
        }
    }
}

private enum class Screen { MAIN, ABOUT, LOG }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainScreen(dpibreak: Dpibreak, settings: Settings, onShowAbout: () -> Unit) {
    var status by remember { mutableStateOf<Status?>(null) }
    var busy by remember { mutableStateOf<String?>("Checking…") }
    var noRoot by remember { mutableStateOf(false) } // found when starting or stopping
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val haptic = rememberHaptic()

    // Check whenever the app comes to the screen, as dpibreak may have
    // stopped in the meantime.
    LifecycleResumeEffect(Unit) {
        val job = scope.launch {
            val before = busy
            if (before != null && status != null) return@launch // starting or stopping
            val now = withContext(Dispatchers.IO) { dpibreak.status() }
            // Leave it to a start or stop begun in the meantime.
            if (busy == before) {
                status = now
                busy = null
            }
        }
        onPauseOrDispose { job.cancel() }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("DPIBreak") },
                actions = {
                    // Straight to the page, as in WireGuard.
                    IconButton(onClick = onShowAbout) {
                        Icon(Icons.Default.MoreVert, contentDescription = "About")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier.padding(padding).verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            MainSwitch(
                title = busy ?: if (status == Status.RUNNING) "Running" else "Stopped",
                checked = status == Status.RUNNING,
                // Not locked without root, so that it can be tried again
                // once root is granted.
                enabled = busy == null,
                onCheckedChange = { on ->
                    haptic(if (on) HapticFeedbackType.ToggleOn else HapticFeedbackType.ToggleOff)
                    busy = if (on) "Starting…" else "Stopping…"
                    scope.launch {
                        val outcome = withContext(Dispatchers.IO) {
                            if (on) dpibreak.start(settings.args()) else dpibreak.stop()
                        }
                        noRoot = outcome == Outcome.NoRoot
                        error = (outcome as? Outcome.Failed)?.message
                        status = withContext(Dispatchers.IO) { dpibreak.status() }
                        busy = null
                        // It may take a while, so tell when it is done.
                        haptic(if (outcome == Outcome.Done) HapticFeedbackType.Confirm else HapticFeedbackType.Reject)
                    }
                },
            )
            if (noRoot) ErrorCard("Need root access")
            error?.let { ErrorCard(it, monospace = true) }
            // Options apply when dpibreak starts, so they are locked while it runs.
            SettingsSection(settings, enabled = busy == null && status != Status.RUNNING)
        }
    }

}

/** The on/off bar at the top of a screen, as in Android's Wi-Fi settings. */
@Composable
private fun MainSwitch(
    title: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Surface(
        Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        color = if (checked) {
            MaterialTheme.colorScheme.primaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceContainerHighest
        },
    ) {
        Row(
            Modifier
                .toggleable(checked, enabled = enabled, role = Role.Switch, onValueChange = onCheckedChange)
                .padding(horizontal = 24.dp, vertical = 20.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                title,
                Modifier.weight(1f),
                style = MaterialTheme.typography.titleLarge,
                color = LocalContentColor.current.copy(alpha = if (enabled) 1f else 0.38f),
            )
            // The whole bar toggles, so the switch itself takes no clicks.
            Switch(checked = checked, onCheckedChange = null, enabled = enabled)
        }
    }
}

/** What went wrong when starting or stopping, under the switch that did it. */
@Composable
private fun ErrorCard(message: String, monospace: Boolean = false) {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
        ),
    ) {
        Text(
            message.trimEnd(),
            Modifier.padding(horizontal = 24.dp, vertical = 16.dp),
            fontFamily = if (monospace) FontFamily.Monospace else null,
            style = if (monospace) MaterialTheme.typography.bodySmall else LocalTextStyle.current,
        )
    }
}

@Composable
private fun SettingsSection(settings: Settings, enabled: Boolean) {
    Column {
        FieldItem(
            "Segment order",
            "-o",
            value = settings.segmentOrder,
            onValueChange = { settings.segmentOrder = it },
            default = "0,1",
            enabled = enabled,
        )
        SwitchItem(
            "Fake ClientHello",
            "--fake",
            checked = settings.fake,
            onCheckedChange = { settings.fake = it },
            enabled = enabled,
        )
        Column(Modifier.padding(start = 24.dp)) {
            val fakeEnabled = enabled && settings.fake
            FieldItem(
                "TTL",
                "--fake-ttl",
                value = settings.fakeTtl,
                onValueChange = { settings.fakeTtl = it },
                default = "8",
                enabled = fakeEnabled,
                keyboardType = KeyboardType.Number,
            )
            SwitchItem(
                "Auto TTL",
                "--fake-autottl",
                checked = settings.fakeAutoTtl,
                onCheckedChange = { settings.fakeAutoTtl = it },
                enabled = fakeEnabled,
            )
        }
    }
}

/** A setting with its dpibreak flag. An empty [value] shows [default] dimmed. */
@Composable
private fun FieldItem(
    title: String,
    flag: String,
    value: String,
    onValueChange: (String) -> Unit,
    default: String,
    enabled: Boolean,
    keyboardType: KeyboardType = KeyboardType.Text,
) {
    ListItem(
        enabled = enabled,
        supportingContent = { Text(flag, fontFamily = FontFamily.Monospace) },
        trailingContent = {
            OutlinedTextField(
                value = value,
                onValueChange = onValueChange,
                modifier = Modifier.width(96.dp),
                enabled = enabled,
                // Not the small text of the trailing slot.
                textStyle = MaterialTheme.typography.bodyLarge,
                // No label, so that the placeholder shows even unfocused.
                placeholder = { Text(default) },
                keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
                singleLine = true,
            )
        },
    ) {
        Text(title)
    }
}

@Composable
private fun SwitchItem(
    title: String,
    flag: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean,
) {
    val haptic = rememberHaptic()
    ListItem(
        checked = checked,
        onCheckedChange = {
            haptic(if (it) HapticFeedbackType.ToggleOn else HapticFeedbackType.ToggleOff)
            onCheckedChange(it)
        },
        enabled = enabled,
        supportingContent = { Text(flag, fontFamily = FontFamily.Monospace) },
        trailingContent = { Switch(checked = checked, onCheckedChange = null, enabled = enabled) },
    ) {
        Text(title)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AboutScreen(onShowLog: () -> Unit, onBack: () -> Unit) {
    val uri = LocalUriHandler.current
    val repository = BuildConfig.REPOSITORY.removeSuffix(".git")

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("About") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(Modifier.padding(padding).verticalScroll(rememberScrollState())) {
            ListItem(
                onClick = { uri.openUri(BuildConfig.HOMEPAGE) },
                leadingContent = { AppIcon() },
                supportingContent = { Text("${version()}\n${BuildConfig.DESCRIPTION}") },
            ) {
                Text("DPIBreak", style = MaterialTheme.typography.titleLarge)
            }
            AboutItem("View log", "Log of the last run", onShowLog)
            AboutItem("Latest release", "$repository/releases/latest") { uri.openUri("$repository/releases/latest") }
            AboutItem("Bug report", "$repository/issues") { uri.openUri("$repository/issues") }
            AboutItem("License", BuildConfig.LICENSE) { uri.openUri(LICENSE_URL) }
        }
    }
}

/** An item of [AboutScreen], lined up with the name next to [AppIcon]. */
@Composable
private fun AboutItem(title: String, summary: String, onClick: () -> Unit) {
    ListItem(
        onClick = onClick,
        leadingContent = { Spacer(Modifier.size(APP_ICON)) },
        supportingContent = { Text(summary) },
    ) {
        Text(title)
    }
}

/** The launcher icon. Compose cannot draw an adaptive icon, so its layers. */
@Composable
private fun AppIcon() {
    Box(
        Modifier
            .size(APP_ICON)
            .clip(RoundedCornerShape(APP_ICON / 4))
            .background(colorResource(R.color.ic_launcher_background)),
        contentAlignment = Alignment.Center,
    ) {
        // The visible part of an adaptive icon is the middle 72 of 108dp.
        Image(
            painterResource(R.drawable.ic_launcher_foreground),
            contentDescription = null,
            Modifier.requiredSize(APP_ICON * 108 / 72),
        )
    }
}

private val APP_ICON = 48.dp

/**
 * Haptic feedback, only on phones whose vibrator makes it crisp, not a
 * buzz. It still follows the system setting for touch feedback.
 */
@Composable
private fun rememberHaptic(): (HapticFeedbackType) -> Unit {
    val feedback = LocalHapticFeedback.current
    val context = LocalContext.current
    return remember(feedback) {
        val vibrator = context.getSystemService(Vibrator::class.java)
        val crisp = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            vibrator.areAllPrimitivesSupported(
                VibrationEffect.Composition.PRIMITIVE_CLICK,
                VibrationEffect.Composition.PRIMITIVE_TICK,
            )
        if (crisp) feedback::performHapticFeedback else { _ -> }
    }
}

private const val LICENSE_URL = "https://git.dilluti0n.com/dpibreak.git/plain/COPYING"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LogScreen(logFile: File, onBack: () -> Unit) {
    var log by remember { mutableStateOf("") }
    val scroll = rememberScrollState()

    LaunchedEffect(logFile) {
        while (true) {
            log = withContext(Dispatchers.IO) { readTail(logFile) }
            delay(1000)
        }
    }
    // Follow the end of the log as it grows.
    LaunchedEffect(scroll) {
        snapshotFlow { scroll.maxValue }.collect { scroll.scrollTo(it) }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Log") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        SelectionContainer(Modifier.padding(padding).fillMaxSize().verticalScroll(scroll)) {
            Text(
                log.ifEmpty { "No log yet" },
                Modifier.padding(16.dp),
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/** The last [max] bytes of [file], from the first full line. */
private fun readTail(file: File, max: Long = 64 * 1024): String = runCatching {
    RandomAccessFile(file, "r").use { f ->
        val length = f.length()
        val start = maxOf(0, length - max)
        val bytes = ByteArray((length - start).toInt())
        f.seek(start)
        f.readFully(bytes)
        val text = String(bytes)
        if (start > 0) text.substringAfter('\n') else text
    }
}.getOrDefault("")

/** Debug builds also tell the commit they are built from. */
private fun version(): String =
    if (BuildConfig.GIT_COMMIT.isEmpty()) "v${BuildConfig.VERSION_NAME}"
    else "v${BuildConfig.VERSION_NAME} (${BuildConfig.GIT_COMMIT})"
