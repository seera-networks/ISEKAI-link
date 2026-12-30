// ISEKAI LocalLine, the chat app: a thin app around `:portal-shared`, which holds all the code and
// the Rust core. This file only says which app it is: applicationId, name
// (src/main/res/values), signing. `:companion` is the other app; keep the two
// files in step.

plugins {
    id("com.android.application")
}

// The version and the NDK come from `:portal-shared`, so both apps always
// match: version from the release tag (`-PportalVersion=v0.10.7`) or from
// portal-client-ffi's Cargo.toml, versionCode derived from it.
evaluationDependsOn(":portal-shared")
val shared = project(":portal-shared")

/**
 * The release signing key, from the environment, never from the repository.
 *
 * `PORTAL_SIGNING_KEYSTORE` is the path of a keystore file; the release
 * workflow writes it from a secret just before building. With it unset a
 * release build still assembles, unsigned (`localline-release-unsigned.apk`),
 * which is what a contributor without the key gets -- and the workflow
 * refuses to publish such an APK rather than attaching something that will
 * not install. Both apps are signed with the same key.
 */
val portalSigningKeystore: String? = System.getenv("PORTAL_SIGNING_KEYSTORE")?.ifBlank { null }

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
    // Must differ from the library's (`tools.isekai.portalclient`); it only
    // names this module's own R and BuildConfig, which nothing uses.
    namespace = "tools.isekai.localline"
    compileSdk = 36
    // The app is what strips the native libraries when packaging, so it needs
    // the NDK too (see the comment on ndkVersion in :portal-shared).
    ndkVersion = shared.extensions.getByType<com.android.build.api.dsl.LibraryExtension>().ndkVersion

    defaultConfig {
        // New with the LocalLine name (#491). Up to v0.10.9 this app was
        // `tools.isekai.lmchat` ("ISEKAI LMChat", never on Google Play) and up
        // to v0.10.6 `tools.isekai.portalclient` ("Portal Client"), so Android
        // sees this as a new app: install it, sign in and pair once, uninstall
        // the old.
        applicationId = "tools.isekai.localline"
        minSdk = 29
        targetSdk = 36
        versionCode = shared.extra["portalVersionCode"] as Int
        versionName = shared.extra["portalVersionName"] as String
        // Auth0 redirect: its own scheme (the applicationId), so a sign-in
        // started here can only come back here, even with Companion or a
        // camera app installed.
        // Must be listed in the Auth0 application's Allowed Callback URLs as
        // "<scheme>://callback". One value feeds both the manifest's
        // intent-filter and the redirect_uri the app sends (Auth0Config.kt).
        val authCallbackScheme = "tools.isekai.localline"
        manifestPlaceholders["authCallbackScheme"] = authCallbackScheme
        resValue("string", "auth_callback_scheme", authCallbackScheme)
        // Package native code only for the ABIs the Rust core and msquic are
        // built for (`-PportalAbis`, arm64-v8a by default). Without this, JNA's
        // AAR adds libjnidispatch.so for seven other ABIs that could never run
        // the app anyway, and its 4 KB-aligned x86_64 copy fails Google Play's
        // 16 KB page-size check for apps targeting Android 15+.
        @Suppress("UNCHECKED_CAST")
        ndk { abiFilters += shared.extra["portalAbis"] as List<String> }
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
        if (portalSigningKeystore != null) {
            create("release") {
                storeFile = file(portalSigningKeystore)
                storePassword = System.getenv("PORTAL_SIGNING_STORE_PASSWORD")
                keyAlias = System.getenv("PORTAL_SIGNING_KEY_ALIAS")
                keyPassword = System.getenv("PORTAL_SIGNING_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        getByName("release") {
            if (portalSigningKeystore != null) {
                signingConfig = signingConfigs.getByName("release")
            }
            // Off on purpose, as in :portal-shared: R8 would remove JNA and
            // the generated UniFFI bindings as unused.
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":portal-shared"))
}
