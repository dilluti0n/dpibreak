// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dpibreak = Dpibreak(this)
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) { App(dpibreak) }
            }
        }
    }
}

@Composable
private fun App(dpibreak: Dpibreak) {
    var status by remember { mutableStateOf<Status?>(null) } // null: busy
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        status = withContext(Dispatchers.IO) { dpibreak.status() }
    }

    Column(
        Modifier.safeDrawingPadding().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        if (status == Status.NO_ROOT) {
            Text("Need root access", color = MaterialTheme.colorScheme.error)
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column {
                Text("DPIBreak", style = MaterialTheme.typography.titleLarge)
                Text(version(), style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.weight(1f))
            Switch(
                checked = status == Status.RUNNING,
                enabled = status == Status.RUNNING || status == Status.STOPPED,
                onCheckedChange = { on ->
                    status = null
                    scope.launch {
                        error = withContext(Dispatchers.IO) {
                            if (on) dpibreak.start() else dpibreak.stop()
                        }
                        status = withContext(Dispatchers.IO) { dpibreak.status() }
                    }
                },
            )
        }
        error?.let { Text(it, fontFamily = FontFamily.Monospace) }
    }
}

private fun version(): String =
    if (BuildConfig.GIT_COMMIT.isEmpty()) BuildConfig.VERSION_NAME
    else "${BuildConfig.VERSION_NAME} (${BuildConfig.GIT_COMMIT})"
