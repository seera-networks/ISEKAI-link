pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "IsekaiAndroid"

// One Gradle root for every ISEKAI Android app. Build one app at a time by
// naming its module (`:app:assembleDebug`, `:portal:assembleRelease`): a bare
// `assembleDebug` builds all three, and each pulls in a full Rust/msquic
// cross-compile.
//
// - `:app`           ISEKAI Camera client (isekai-client-ffi)
// - `:portal`        ISEKAI Portal, the chat app        (tools.isekai.portalclient)
// - `:companion`     ISEKAI Portal Companion            (tools.isekai.portalclient.companion)
// - `:portal-shared` the code both Portal apps run, and the portal-client-ffi build
include(":app")
include(":portal-shared", ":portal", ":companion")
