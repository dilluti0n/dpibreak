// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.mutableStateOf
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty

/** Options for dpibreak, kept across restarts. An empty value means dpibreak's default. */
class Settings(context: Context) {
    // Device-protected storage, as for the pid and log files.
    private val prefs = context.createDeviceProtectedStorageContext()
        .getSharedPreferences("settings", Context.MODE_PRIVATE)

    var segmentOrder by string("segment_order")
    var fake by boolean("fake")
    var fakeTtl by string("fake_ttl")
    var fakeAutoTtl by boolean("fake_autottl")

    fun args(): List<String> = buildList {
        if (segmentOrder.isNotBlank()) add("--segment-order=${segmentOrder.trim()}")
        if (fake) {
            add("--fake")
            // Each of these turns --fake on by itself, so only with it.
            if (fakeTtl.isNotBlank()) add("--fake-ttl=${fakeTtl.trim()}")
            if (fakeAutoTtl) add("--fake-autottl")
        }
    }

    private fun string(key: String) =
        pref(prefs.getString(key, "")!!) { putString(key, it) }

    private fun boolean(key: String) =
        pref(prefs.getBoolean(key, false)) { putBoolean(key, it) }

    /** Compose state, written through to [prefs]. */
    private fun <T> pref(initial: T, put: SharedPreferences.Editor.(T) -> Unit) =
        object : ReadWriteProperty<Any?, T> {
            private val state = mutableStateOf(initial)

            override fun getValue(thisRef: Any?, property: KProperty<*>) = state.value

            override fun setValue(thisRef: Any?, property: KProperty<*>, value: T) {
                state.value = value
                prefs.edit().apply { put(value) }.apply()
            }
        }
}
