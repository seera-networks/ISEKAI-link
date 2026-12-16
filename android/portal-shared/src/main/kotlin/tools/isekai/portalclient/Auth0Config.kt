package tools.isekai.portalclient

import android.content.Context

/**
 * Where the app logs in, and what it asks a token for.
 *
 * Copied from `cameraclient/Auth0Config.kt` -- `domain`/`clientId`/`audience`
 * are shared across every ISEKAI-link app (native OAuth client, no secret, so
 * this is an identifier not a credential).
 *
 * The redirect scheme is per app (2026-12, ISK-258): ISEKAI Companion uses
 * `tools.isekai.companion://callback`; ISEKAI LocalLine keeps the shared
 * `isekaiviewer://callback` (also the camera apps') until its own,
 * `tools.isekai.localline://callback`, is in Auth0's Allowed Callback URLs.
 *
 * This revisits Kozuka's "unified callback" decision (2026-08-24), which had
 * every ISEKAI-link app share `isekaiviewer://callback` so a new app needed
 * no change to Auth0's Allowed Callback URLs, accepting Android's "Open with"
 * chooser when two of them are installed. In practice the chooser came up on
 * every sign-in with LocalLine and Companion side by side, and picking the
 * wrong app silently drops that sign-in. The cost is one Allowed Callback
 * URLs entry per app.
 *
 * **This is a UX question, not a security one, because the flow is
 * Authorization Code + PKCE** (`Auth0Client.kt`): the code this redirect
 * carries is worthless without the verifier, which never leaves this app's
 * memory. A second app that claims the same scheme gets a code it cannot
 * redeem, not a stolen session.
 *
 * Each app module sets the scheme once, in its build.gradle.kts, for both the
 * manifest's intent-filter (`authCallbackScheme` placeholder) and the
 * `auth_callback_scheme` string resource read here, so the two can't drift.
 */
object Auth0Config {
    const val DOMAIN = "seera-networks.jp.auth0.com"
    const val CLIENT_ID = "FeDSXYhJsfV1d9v6JyBte874R6En4tok"
    const val AUDIENCE = "https://masque.seera-networks.com/"

    /** `offline_access` is what makes Auth0 return a refresh token. */
    const val SCOPE = "openid profile email offline_access"

    /** The scheme half of the redirect URI, set per app (see the class doc). */
    fun callbackScheme(context: Context): String = context.getString(R.string.auth_callback_scheme)

    fun redirectUri(context: Context): String = "${callbackScheme(context)}://callback"
}
