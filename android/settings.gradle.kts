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
// naming its module (`:app:assembleDebug`, `:lmchat:assembleRelease`): a bare
// `assembleDebug` builds all three, and each pulls in a full Rust/msquic
// cross-compile.
//
// - `:app`           ISEKAI Camera client (isekai-client-ffi)
// - `:lmchat`        ISEKAI LMChat, the chat app        (tools.isekai.lmchat)
// - `:companion`     ISEKAI Companion                   (tools.isekai.companion)
// - `:portal-shared` the code both Portal apps run, and the portal-client-ffi build
include(":app")
include(":portal-shared", ":lmchat", ":companion")
