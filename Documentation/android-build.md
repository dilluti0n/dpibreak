# Building the Android app

The app lives in `android/`. It needs root on the device, and runs
DPIBreak through `su`.

## Requirements

- JDK 17 or newer
- GNU make
- Android SDK. Point to it with `ANDROID_HOME`, or with `sdk.dir` in
  `android/local.properties`. Missing SDK platforms are downloaded on
  the first build.
- Rust toolchain, with the `aarch64-unknown-linux-musl` target and the
  `llvm-tools` component:

      rustup target add aarch64-unknown-linux-musl
      rustup component add llvm-tools

No Android NDK or aarch64 cross compiler is needed.

## Build

    cd android
    ./gradlew assembleDebug

The APK is at `android/app/build/outputs/apk/debug/app-debug.apk`. To
build and install it on a device connected with adb at once:

    ./gradlew installDebug

Either command first runs
`make build BUILD_TARGET=aarch64-unknown-linux-musl` in the top
directory, which builds the binary the same way as the release
tarball, then packages
`dist/aarch64-unknown-linux-musl/dpibreak` into the APK as
`lib/arm64-v8a/libdpibreak.so`. Android extracts it to the app's
native library directory, from where it is run.
