// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import android.content.Context
import java.io.File

enum class Status { STOPPED, RUNNING }

sealed interface Outcome {
    data object Done : Outcome
    data object NoRoot : Outcome
    data class Failed(val message: String) : Outcome
}

class Dpibreak(context: Context) {
    private val bin = File(context.applicationInfo.nativeLibraryDir, "libdpibreak.so").path

    // Device-protected storage, so that it is usable before the first unlock.
    private val dir = context.createDeviceProtectedStorageContext().filesDir
    private val pidFile = File(dir, "dpibreak.pid").path
    val logFile = File(dir, "dpibreak.log")

    // dpibreak holds flock on the pid file while running, so a stale
    // file left by a crash does not count. toybox flock takes an fd.
    private val isRunning = "{ [ -f $pidFile ] && ! (flock -n -x 3) 3<$pidFile 2>/dev/null; }"

    /**
     * The pid file is readable by the app, so this needs no root, and does
     * not make a root manager notify the user each time.
     */
    fun status(): Status {
        val r = Shell.run("sh", "$isRunning && echo running\n")
        return if (r?.output?.trim() == "running") Status.RUNNING else Status.STOPPED
    }

    fun start(args: List<String>): Outcome = asRoot(
        """
            DPIBREAK_PID_FILE=$pidFile DPIBREAK_LOG_FILE=$logFile $bin -d ${args.joinToString(" ", transform = ::quote)} || exit 1
            sleep 0.5
            $isRunning && exit 0
            tail -n 20 $logFile
            exit 1
        """
    )

    fun stop(): Outcome = asRoot(
        """
            $isRunning || exit 0
            pid=${'$'}(cat $pidFile) && kill "${'$'}pid" || exit 1
            i=0
            while $isRunning && [ ${'$'}i -lt 50 ]; do sleep 0.1; i=${'$'}((i + 1)); done
            $isRunning && { echo "pid ${'$'}pid did not exit"; exit 1; }
            exit 0
        """
    )

    /** Run [script] with `su`. It is denied if [ROOT] is not printed. */
    private fun asRoot(script: String): Outcome {
        val r = Shell.run(
            "su",
            "[ \"\$(id -u)\" = 0 ] || exit 1\necho $ROOT\n" + script.trimIndent() + "\n",
        ) ?: return Outcome.NoRoot
        val i = r.output.indexOf(ROOT)
        return when {
            i < 0 -> Outcome.NoRoot
            r.code == 0 -> Outcome.Done
            else -> Outcome.Failed(
                r.output.substring(i + ROOT.length).trim().ifEmpty { "exit code ${r.code}" },
            )
        }
    }

    /** Quote [s] as one shell word: the script runs as root. */
    private fun quote(s: String) = "'" + s.replace("'", "'\\''") + "'"

    companion object {
        private const val ROOT = "dpibreak: running as root"
    }
}
