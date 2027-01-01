plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// ── The Rust core, and the bindings onto it ──────────────────────────────────
//
// Neither is committed. The bindings are generated from the Rust interface, so
// a copy in the tree is a copy that goes stale — the interface changes, the
// Kotlin does not, and nothing says so until an app that compiled fine fails at
// runtime. iOS generates its Swift bindings from the built library for exactly
// this reason (`.github/workflows/ios-ffi.yml`), and this is the same shape.

/// Where `uniffi-bindgen` writes, and where Kotlin compilation reads from.
val uniffiOutputDir = layout.buildDirectory.dir("generated/uniffi")

/// The workspace root, two directories up from `android/camera`.
val rustDir = rootProject.file("../rust")

/// Build the FFI crate **for the host** and generate the Kotlin bindings from
/// the library it produces.
///
/// The host build is deliberate: `uniffi-bindgen` reads the interface out of
/// any build of the crate, and the interface does not vary by target. Making
/// this wait on the Android cross-compile would tie a Kotlin-only step to the
/// NDK.
val generateUniFfiBindings by tasks.registering(Exec::class) {
    group = "build"
    description = "Generate the Kotlin bindings from isekai-client-ffi"
    workingDir = rustDir
    outputs.dir(uniffiOutputDir)
    // Rebuild when the interface could have moved.
    inputs.files(fileTree("$rustDir/isekai-client-ffi/src"))
    commandLine(
        "sh", "-c",
        listOf(
            "set -eu",
            "cargo build -p isekai-client-ffi",
            "LIB=${'$'}(ls target/debug/libisekai_client_ffi.so 2>/dev/null " +
                "|| ls target/debug/libisekai_client_ffi.dylib)",
            "./target/debug/uniffi-bindgen generate --library \"${'$'}LIB\" " +
                "--language kotlin --out-dir \"${uniffiOutputDir.get().asFile}\"",
        ).joinToString("\n"),
    )
}

/** cargo's target triple for each Android ABI name. */
val rustTargetOf = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "x86_64" to "x86_64-linux-android",
    "armeabi-v7a" to "armv7-linux-androideabi",
    "x86" to "i686-linux-android",
)

/**
 * Which ABIs to cross-compile for: `arm64-v8a` unless `-PcameraAbis` says
 * otherwise, as `-PportalAbis` does for the portal apps.
 *
 * A phone needs `arm64-v8a` alone. An x86_64 emulator image runs an arm64
 * build only through ARM translation, which is slow and not how a tester's
 * x86_64 device would run a native build; for one, build its own ABI too:
 *
 *     ./gradlew -PcameraAbis=arm64-v8a,x86_64 :camera:assembleDebug
 *
 * A property rather than a second fixed entry: each ABI is a full native
 * build of msquic and quictls.
 */
val cameraAbis: List<String> = run {
    // A bare `-PcameraAbis=` or a trailing comma leaves empty entries.
    val asked = (findProperty("cameraAbis") as String? ?: "")
        .split(",").map { it.trim() }.filter { it.isNotEmpty() }
    val abis = asked.ifEmpty { listOf("arm64-v8a") }
    // Checked now: cargo-ndk would take a triple too, and fail minutes later.
    val unknown = abis.filter { it !in rustTargetOf }
    if (unknown.isNotEmpty()) {
        throw GradleException(
            "unknown ABI(s) ${unknown.joinToString(", ")} in -PcameraAbis. " +
                "Known: ${rustTargetOf.keys.joinToString(", ")}"
        )
    }
    abis
}

/// Cross-compile the FFI crate for the ABIs the app ships, into `jniLibs`.
///
/// Separate from the bindings on purpose: this one needs the NDK and
/// `cargo-ndk`, and a developer who only wants the app to compile does not.
val generateJniLibs by tasks.registering(Exec::class) {
    group = "build"
    description = "Cross-compile isekai-client-ffi into camera/src/main/jniLibs"
    workingDir = rustDir
    doFirst {
        // **Sweep the ABIs not being built.** `src/main/jniLibs` is a source
        // directory nothing cleans, so a library from an earlier build with
        // another `-PcameraAbis` would be packaged -- and on an x86_64
        // emulator the loader prefers that stale x86_64 one.
        file("src/main/jniLibs").listFiles()
            ?.filter { it.isDirectory && it.name !in cameraAbis }
            ?.forEach {
                logger.lifecycle("generateJniLibs: removing stale ${it.name} libraries")
                it.deleteRecursively()
            }
    }
    commandLine(
        listOf("cargo", "ndk") +
            cameraAbis.flatMap { listOf("-t", it) } +
            listOf(
                // The same API level as `minSdk` above, and as the `ANDROID_PLATFORM`
                // seera-msquic's build script passes to CMake. cargo-ndk defaults to
                // 21, which puts `--target=aarch64-linux-android21` in the CFLAGS
                // CMake inherits — and msquic's selfsign_openssl.c calls `glob()`,
                // which bionic only declares from 28. The two halves of the same
                // native build have to agree on this number.
                //
                // Spelled out: `-p` is cargo's `--package`, and cargo-ndk passes it
                // straight through ("unknown package: 29").
                "--platform", "29",
                "-o", file("src/main/jniLibs").absolutePath,
                "build", "-p", "isekai-client-ffi",
            ),
    )
    doLast {
        // cargo-ndk only copies isekai-client-ffi's own cdylib. seera-msquic's
        // build.rs produces msquic as a *separate* shared object beside it
        // rather than linking it statically, and libisekai_client_ffi.so
        // dlopens that at runtime -- confirmed the hard way by a `library
        // "libmsquic.so" not found` UnsatisfiedLinkError crashing the app on
        // launch. Same fix as android/portal-shared/build.gradle.kts's
        // generateJniLibs task; mirrored here since this workspace-level
        // build shares rustDir's target/ directly rather than a per-crate one.
        //
        // Per ABI: each builds its own msquic.
        for (abi in cameraAbis) {
            val triple = rustTargetOf.getValue(abi)
            val libmsquic = fileTree("$rustDir/target/$triple/debug/build") {
                include("**/out/lib/libmsquic.so")
            }.files.maxByOrNull { it.lastModified() }
                ?: throw GradleException(
                    "libmsquic.so not found under target/$triple's build output"
                )
            copy {
                from(libmsquic)
                into(file("src/main/jniLibs/$abi"))
            }
        }
    }
}

/**
 * One debug key for every CI build (ISK-296), from the environment, never from
 * the repository. The Android workflow writes it from a secret just before
 * building, so a new test build installs over the last one (`adb install -r`)
 * and keeps the app's Endpoint key, pairing and sign-in. Unset (a fork, a
 * local build) means Android's own per-machine debug key, as before. It signs
 * debug builds only; the release key is a different one.
 */
val debugSigningKeystore: String? = System.getenv("ISEKAI_DEBUG_KEYSTORE")?.ifBlank { null }

android {
    namespace = "tools.isekai.cameraclient"
    compileSdk = 34
    // The same NDK the portal apps pin (`:portal-shared`). r29 links for 16 KB
    // pages by default; the older NDK the CI runner ships left libmsquic.so
    // 4 KB aligned, which Android 15+ warns about and Google Play refuses for
    // apps targeting Android 15. CI installs this exact version and points
    // ANDROID_NDK_HOME/ROOT at it, so cargo-ndk and seera-msquic's CMake
    // build use it too.
    ndkVersion = "29.0.14206865"

    defaultConfig {
        applicationId = "tools.isekai.cameraclient"
        // Matches the Rust core's own floor: seera-msquic's selfsign_openssl.c
        // calls glob()/globfree(), which bionic only declares starting at
        // API 28; the whole cross-compile targets 29 for consistency with
        // quictls's own hardcoded sub-build API level. See
        // ~/isekai-link-android-camera-client-setup.md on this machine for
        // the full story.
        minSdk = 29
        targetSdk = 34
        versionCode = 1
        versionName = "0.1"
        // **Only the ABIs the core was built for**, as `:localline` does with
        // `portalAbis`. JNA's AAR carries `libjnidispatch.so` for every ABI;
        // left in, a device whose ABI has JNA but no core picks that directory
        // and the first native call fails -- an x86_64 emulator given an
        // arm64-only APK, or a phone given an x86_64-only one.
        ndk { abiFilters += cameraAbis }
    }

    signingConfigs {
        if (debugSigningKeystore != null) {
            getByName("debug") {
                storeFile = file(debugSigningKeystore)
                // The standard debug-keystore values: the key is the secret,
                // these are not.
                storePassword = "android"
                keyAlias = "androiddebugkey"
                keyPassword = "android"
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDir(uniffiOutputDir)
        }
    }

    composeOptions {
        // Paired with Kotlin 1.9.24 per the Compose-compiler/Kotlin
        // compatibility map.
        kotlinCompilerExtensionVersion = "1.5.14"
    }
}

// Kotlin cannot compile without the bindings, so generating them is not an
// optional extra step somebody has to remember.
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    dependsOn(generateUniFfiBindings)
}

// `generateJniLibs` was registered but nothing ever depended on it, so
// `assembleDebug`/`installDebug` packaged whatever happened to already be
// sitting in `src/main/jniLibs` -- nothing, on a fresh checkout -- and
// produced an APK that launches fine (native calls are lazy) and then hits
// `UnsatisfiedLinkError: library "libisekai_client_ffi.so" not found` the
// first time one actually runs. Every AGP variant has its own
// `merge<Variant>JniLibFolders` task that gathers `src/main/jniLibs` right
// before packaging; hooking there (rather than `KotlinCompile`, like the
// bindings above) keeps a Kotlin-only compile from requiring the NDK, per
// `generateJniLibs`'s own doc comment, while still guaranteeing every real
// build actually has the library it needs to run.
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }
    .configureEach { dependsOn(generateJniLibs) }

dependencies {
    // UniFFI's generated Kotlin bindings load the native library via JNA.
    implementation("net.java.dev.jna:jna:5.14.0@aar")

    val composeBom = platform("androidx.compose:compose-bom:2024.06.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.9.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.2")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.2")
    // ProcessLifecycleOwner: whole-app foreground/background transitions, for
    // the suspend/resume-on-background policy (task 7) -- Android's
    // equivalent of iOS's scenePhase-driven connection suspend/resume
    // (docs/ios_camera_client_plan.md risk R3).
    implementation("androidx.lifecycle:lifecycle-process:2.8.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    debugImplementation("androidx.compose.ui:ui-tooling")

    // Auth0 login: hand-rolled Authorization Code + PKCE through a Custom Tab,
    // same choice iOS made (ASWebAuthenticationSession) over pulling in the
    // full Auth0 SDK -- three requests and a hash doesn't need a dependency.
    implementation("androidx.browser:browser:1.8.0")

    // Encrypted storage for the endpoint key PEM and the Auth0 session --
    // Android's equivalent of iOS's Keychain.
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    // QR pairing: CameraX for the preview/analysis pipeline, ML Kit for the
    // actual barcode decode. 1.4 and later ship libimage_processing_util_jni.so
    // aligned for 16 KB pages; 1.3.4's was 4 KB aligned.
    val cameraxVersion = "1.4.2"
    implementation("androidx.camera:camera-core:$cameraxVersion")
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-view:$cameraxVersion")
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
}
