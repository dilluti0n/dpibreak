// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package com.dilluti0n.dpibreak

import java.io.IOException

object RootShell {
    class Result(val code: Int, val output: String)

    /** Run [script] with `su`. Returns null if `su` cannot be started. */
    fun run(script: String): Result? {
        val process = try {
            ProcessBuilder("su").redirectErrorStream(true).start()
        } catch (_: IOException) {
            return null
        }
        process.outputStream.bufferedWriter().use { it.write(script) }
        val output = process.inputStream.bufferedReader().use { it.readText() }
        return Result(process.waitFor(), output)
    }
}
