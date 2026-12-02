// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import java.io.IOException

object Shell {
    class Result(val code: Int, val output: String)

    /** Run [script] with [shell], "sh" or "su". Returns null if it cannot be started. */
    fun run(shell: String, script: String): Result? {
        val process = try {
            ProcessBuilder(shell).redirectErrorStream(true).start()
        } catch (_: IOException) {
            return null
        }
        process.outputStream.bufferedWriter().use { it.write(script) }
        val output = process.inputStream.bufferedReader().use { it.readText() }
        return Result(process.waitFor(), output)
    }
}
