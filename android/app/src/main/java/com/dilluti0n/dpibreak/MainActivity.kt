// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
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
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.withLink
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
    var showLog by rememberSaveable { mutableStateOf(false) }

    if (showLog) {
        BackHandler { showLog = false }
        LogScreen(dpibreak.logFile, onBack = { showLog = false })
    } else {
        MainScreen(dpibreak, settings, onShowLog = { showLog = true })
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainScreen(dpibreak: Dpibreak, settings: Settings, onShowLog: () -> Unit) {
    var status by remember { mutableStateOf<Status?>(null) }
    var busy by remember { mutableStateOf<String?>("Checking…") }
    var noRoot by remember { mutableStateOf(false) } // found when starting or stopping
    var error by remember { mutableStateOf<String?>(null) }
    var menu by remember { mutableStateOf(false) }
    var about by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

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
                    IconButton(onClick = { menu = true }) {
                        Icon(Icons.Default.MoreVert, contentDescription = "More")
                    }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        DropdownMenuItem(
                            text = { Text("View log") },
                            onClick = {
                                menu = false
                                onShowLog()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("About") },
                            onClick = {
                                menu = false
                                about = true
                            },
                        )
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
                    busy = if (on) "Starting…" else "Stopping…"
                    scope.launch {
                        val outcome = withContext(Dispatchers.IO) {
                            if (on) dpibreak.start(settings.args()) else dpibreak.stop()
                        }
                        noRoot = outcome == Outcome.NoRoot
                        error = (outcome as? Outcome.Failed)?.message
                        status = withContext(Dispatchers.IO) { dpibreak.status() }
                        busy = null
                    }
                },
            )
            if (noRoot) ErrorCard("Need root access")
            error?.let { ErrorCard(it, monospace = true) }
            // Options apply when dpibreak starts, so they are locked while it runs.
            SettingsSection(settings, enabled = busy == null && status != Status.RUNNING)
        }
    }

    if (about) AboutDialog(onDismiss = { about = false })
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
    ListItem(
        checked = checked,
        onCheckedChange = onCheckedChange,
        enabled = enabled,
        supportingContent = { Text(flag, fontFamily = FontFamily.Monospace) },
        trailingContent = { Switch(checked = checked, onCheckedChange = null, enabled = enabled) },
    ) {
        Text(title)
    }
}

@Composable
private fun AboutDialog(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text("OK") } },
        title = { Text("DPIBreak") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(BuildConfig.DESCRIPTION)
                Text(version())
                Text(BuildConfig.LICENSE)
                Text(
                    buildAnnotatedString {
                        withLink(LinkAnnotation.Url(BuildConfig.HOMEPAGE)) {
                            append(BuildConfig.HOMEPAGE)
                        }
                    },
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        },
    )
}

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

private fun version(): String =
    if (BuildConfig.GIT_COMMIT.isEmpty()) BuildConfig.VERSION_NAME
    else "${BuildConfig.VERSION_NAME} (${BuildConfig.GIT_COMMIT})"
