// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

import javax.inject.Inject
import javax.xml.parsers.DocumentBuilderFactory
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

// The dpibreak package in Cargo.toml, for the About page.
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
        for (key in listOf("description", "homepage", "repository", "license")) {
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

    // See dpibreakRustc in gradle.properties.
    @get:Input
    abstract val rustc: Property<String>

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
            environment("RUSTC_VERSION", rustc.get())
        }
        val dir = outputDir.get().dir("arm64-v8a").asFile
        dir.mkdirs()
        File(src, "dist/$target/dpibreak").copyTo(File(dir, "libdpibreak.so"), overwrite = true)
    }
}

val buildDpibreak = tasks.register<BuildDpibreak>("buildDpibreak") {
    sourceDir.set(dpibreakDir)
    rustc.set(providers.gradleProperty("dpibreakRustc"))
}

/**
 * Makes the launcher icon from res/icon.svg: its <path> becomes the
 * foreground and its <rect> the background. The SVG has to stay that
 * simple: a <rect> and then a <path> with a translate() and scale(),
 * both with fill="#RRGGBB". Anything else fails the build rather than
 * making a wrong icon.
 */
abstract class LauncherIcon : DefaultTask() {
    @get:InputFile
    abstract val svg: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val file = svg.get().asFile
        fun expect(ok: Boolean, what: String) = check(ok) { "$file: $what; see LauncherIcon" }

        val root = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file).documentElement
        val nodes = root.childNodes
        val children = (0 until nodes.length).map { nodes.item(it) }
            .filterIsInstance<org.w3c.dom.Element>()
        expect(children.map { it.tagName } == listOf("rect", "path"), "expected only a <rect> and a <path>")
        val (rect, path) = children
        for (e in children) {
            expect(!e.hasAttribute("style"), "<${e.tagName}> has style=; use fill=")
            expect(e.getAttribute("fill").matches(Regex("#[0-9A-Fa-f]{6}")), "<${e.tagName}> needs fill=\"#RRGGBB\"")
        }
        val viewBox = root.getAttribute("viewBox").trim().split(Regex("\\s+")).mapNotNull { it.toDoubleOrNull() }
        expect(viewBox.size == 4, "expected viewBox=\"x y width height\"")
        val transform = Regex("""translate\(([^,]+),([^)]+)\)\s*scale\(([^,]+),([^)]+)\)""")
            .matchEntire(path.getAttribute("transform").trim())
        expect(transform != null, "expected <path transform=\"translate(x,y) scale(x,y)\">")
        val (tx, ty, sx, sy) = transform!!.destructured
        val d = path.getAttribute("d").trim().split(Regex("\\s+")).joinToString(" ")

        // The whole SVG goes into the middle 54dp of 108dp. Its shield
        // is then about 48dp high, the usual size for a launcher icon.
        val size = 54.0
        val scale = size / maxOf(viewBox[2], viewBox[3])
        val offset = (108 - size) / 2

        val out = outputDir.get().asFile
        File(out, "drawable").mkdirs()
        File(out, "drawable/ic_launcher_foreground.xml").writeText(
            """
            <vector xmlns:android="http://schemas.android.com/apk/res/android"
                android:width="108dp" android:height="108dp"
                android:viewportWidth="108" android:viewportHeight="108">
                <group android:scaleX="$scale" android:scaleY="$scale"
                    android:translateX="${offset - viewBox[0] * scale}"
                    android:translateY="${offset - viewBox[1] * scale}">
                    <group android:scaleX="$sx" android:scaleY="$sy"
                        android:translateX="$tx" android:translateY="$ty">
                        <path android:fillColor="${path.getAttribute("fill")}"
                            android:pathData="$d" />
                    </group>
                </group>
            </vector>
            """.trimIndent(),
        )
        File(out, "values").mkdirs()
        File(out, "values/ic_launcher.xml").writeText(
            """
            <resources>
                <color name="ic_launcher_background">${rect.getAttribute("fill")}</color>
            </resources>
            """.trimIndent(),
        )
    }
}

val launcherIcon = tasks.register<LauncherIcon>("launcherIcon") {
    svg.set(dpibreakDir.file("res/icon.svg"))
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(buildDpibreak, BuildDpibreak::outputDir)
        variant.sources.res?.addGeneratedSourceDirectory(launcherIcon, LauncherIcon::outputDir)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.11.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
}
