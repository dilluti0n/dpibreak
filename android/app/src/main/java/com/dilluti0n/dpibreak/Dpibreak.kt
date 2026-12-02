// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import android.content.Context
import java.io.File

enum class Status { NO_ROOT, STOPPED, RUNNING }

class Dpibreak(context: Context) {
    private val bin = File(context.applicationInfo.nativeLibraryDir, "libdpibreak.so").path

    // Device-protected storage, so that it is usable before the first unlock.
    private val dir = context.createDeviceProtectedStorageContext().filesDir
    private val pidFile = File(dir, "dpibreak.pid").path
    private val logFile = File(dir, "dpibreak.log").path

    // dpibreak holds flock on the pid file while running, so a stale
    // file left by a crash does not count. toybox flock takes an fd.
    private val isRunning = "{ [ -f $pidFile ] && ! (flock -n -x 3) 3<$pidFile 2>/dev/null; }"

    /** Each call is one `su` request, so the root check comes along. */
    fun status(): Status {
        val r = RootShell.run("$IS_ROOT\n$isRunning && echo running || echo stopped\n")
        return when {
            r == null || r.code != 0 -> Status.NO_ROOT
            r.output.trim().endsWith("running") -> Status.RUNNING
            else -> Status.STOPPED
        }
    }

    /** Returns null on success, or what went wrong. */
    fun start(): String? = check(
        RootShell.run(
            """
            $IS_ROOT
            DPIBREAK_PID_FILE=$pidFile DPIBREAK_LOG_FILE=$logFile $bin -d || exit 1
            sleep 0.5
            $isRunning && exit 0
            tail -n 20 $logFile
            exit 1
            """.trimIndent() + "\n"
        )
    )

    /** Returns null on success, or what went wrong. */
    fun stop(): String? = check(
        RootShell.run(
            """
            $IS_ROOT
            $isRunning || exit 0
            pid=${'$'}(cat $pidFile) && kill "${'$'}pid" || exit 1
            i=0
            while $isRunning && [ ${'$'}i -lt 50 ]; do sleep 0.1; i=${'$'}((i + 1)); done
            $isRunning && { echo "pid ${'$'}pid did not exit"; exit 1; }
            exit 0
            """.trimIndent() + "\n"
        )
    )

    private fun check(r: RootShell.Result?): String? = when {
        r == null -> "su not found"
        r.code == 0 -> null
        else -> r.output.ifBlank { "exit code ${r.code}" }
    }

    companion object {
        private const val IS_ROOT = "[ \"\$(id -u)\" = 0 ] || exit 1"
    }
}
