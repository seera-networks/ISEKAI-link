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
// naming its module (`:camera:assembleDebug`, `:localline:assembleRelease`): a bare
// `assembleDebug` builds all three, and each pulls in a full Rust/msquic
// cross-compile.
//
// - `:camera`        ISEKAI Camera client (isekai-client-ffi)   (tools.isekai.cameraclient)
// - `:localline`     ISEKAI LocalLine, the chat app     (tools.isekai.localline)
// - `:companion`     ISEKAI Companion                   (tools.isekai.companion)
// - `:portal-shared` the code both Portal apps run, and the portal-client-ffi build
include(":camera")
include(":portal-shared", ":localline", ":companion")
