package tools.isekai.portalclient

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.widget.Toast

/** Where feedback from the apps goes (ISK-25): the address the website and docs give. */
const val FEEDBACK_ADDRESS = "support@seera-networks.com"

/**
 * Opens the phone's email app with a message to [FEEDBACK_ADDRESS].
 *
 * **Only what a reader needs to place the report, and nothing that names the
 * device**: the app, its version and the Android version go in the draft,
 * where the person sees them and can delete them before sending. No Endpoint
 * ID, account or address. Nothing is sent by the app itself.
 */
fun sendFeedback(context: Context) {
    val app = context.applicationInfo.loadLabel(context.packageManager).toString()
    val version = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName
    }.getOrNull() ?: "unknown"
    val body = "\n\n--\n$app $version, Android ${Build.VERSION.RELEASE}\n"
    val intent = Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:")).apply {
        putExtra(Intent.EXTRA_EMAIL, arrayOf(FEEDBACK_ADDRESS))
        putExtra(Intent.EXTRA_SUBJECT, "$app feedback")
        putExtra(Intent.EXTRA_TEXT, body)
    }
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, context.getString(R.string.no_email_app, FEEDBACK_ADDRESS), Toast.LENGTH_LONG).show()
    }
}
