package tools.isekai.cameraclient

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * Receives the Auth0 redirect and hands it to MainActivity (ISK-297).
 *
 * The sign-in Custom Tab opens in the app's own task, on top of MainActivity.
 * Starting MainActivity with CLEAR_TOP | SINGLE_TOP from here finishes
 * everything above it in that task, the Custom Tab included, and delivers
 * the redirect through MainActivity.onNewIntent (before its onResume, which
 * is what Auth0CallbackBroker relies on). This is the redirect-activity
 * pattern AppAuth uses; MainActivity itself keeps singleTop.
 */
class AuthRedirectActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startActivity(
            Intent(this, MainActivity::class.java)
                .setData(intent?.data)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        )
        finish()
    }
}
