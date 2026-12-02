// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

import javax.inject.Inject
import org.gradle.process.ExecOperations

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val dpibreakDir = rootProject.layout.projectDirectory.dir("..")

// Commit the app is built from, e.g. "71c8408d3e4f" or "71c8408d3e4f-dirty".
// Empty if it is not built from a git checkout.
fun gitCommit(): String = runCatching {
    providers.exec {
        workingDir = dpibreakDir.asFile
        commandLine("git", "describe", "--always", "--dirty", "--abbrev=12", "--exclude=*")
        isIgnoreExitValue = true
    }.standardOutput.asText.get().trim()
}.getOrDefault("")

// The dpibreak package in Cargo.toml, for the About dialog.
val cargoPackage: Map<*, *> = run {
    val json = providers.exec {
        workingDir = dpibreakDir.asFile
        commandLine("cargo", "metadata", "--format-version=1", "--no-deps")
    }.standardOutput.asText.get()
    val packages = (groovy.json.JsonSlurper().parseText(json) as Map<*, *>)["packages"] as List<*>
    packages.map { it as Map<*, *> }.first { it["name"] == "dpibreak" }
}

fun quote(s: Any?): String = "\"" + s.toString().replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "com.dilluti0n.dpibreak"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "com.dilluti0n.dpibreak"
        minSdk = 26
        targetSdk = 37
        versionCode = providers.gradleProperty("dpibreakVersionCode").get().toInt()
        versionName = providers.gradleProperty("dpibreakVersionName").get()
        ndk { abiFilters += "arm64-v8a" }
        // Release builds leave it empty, so they do not depend on the
        // state of the checkout; versionName already names the tag.
        buildConfigField("String", "GIT_COMMIT", "\"\"")
        for (key in listOf("description", "homepage", "license")) {
            buildConfigField("String", key.uppercase(), quote(cargoPackage[key]))
        }
    }

    buildTypes {
        debug {
            buildConfigField("String", "GIT_COMMIT", "\"${gitCommit()}\"")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            // Extract libdpibreak.so to nativeLibraryDir so it can be executed.
            useLegacyPackaging = true
            // It is an executable, not a shared library; leave it as is.
            keepDebugSymbols += "**/libdpibreak.so"
        }
    }
}

abstract class BuildDpibreak @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Internal
    abstract val sourceDir: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    init {
        // make and cargo decide what is up to date.
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun build() {
        val target = "aarch64-unknown-linux-musl"
        val src = sourceDir.get().asFile
        // Same as the release tarball: see the build target in Makefile.
        exec.exec {
            workingDir = src
            commandLine("make", "build", "BUILD_TARGET=$target")
        }
        val dir = outputDir.get().dir("arm64-v8a").asFile
        dir.mkdirs()
        File(src, "dist/$target/dpibreak").copyTo(File(dir, "libdpibreak.so"), overwrite = true)
    }
}

val buildDpibreak = tasks.register<BuildDpibreak>("buildDpibreak") {
    sourceDir.set(dpibreakDir)
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(buildDpibreak, BuildDpibreak::outputDir)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.11.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
}
