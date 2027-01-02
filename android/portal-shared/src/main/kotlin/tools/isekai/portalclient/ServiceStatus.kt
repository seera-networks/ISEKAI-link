package tools.isekai.portalclient

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast

/**
 * The public status page (ISK-102): sign-in, connection setup and each relay
 * region, fed by our monitoring. "Is it down, or is it me?" in one tap.
 */
const val SERVICE_STATUS_URL = "https://status.isekai.tools"

/** Open [SERVICE_STATUS_URL] in the browser, or say why not. */
fun openServiceStatus(context: Context) {
    val view = Intent(Intent.ACTION_VIEW, Uri.parse(SERVICE_STATUS_URL))
    try {
        context.startActivity(view)
    } catch (e: ActivityNotFoundException) {
        Toast.makeText(context, context.getString(R.string.no_browser, SERVICE_STATUS_URL), Toast.LENGTH_LONG).show()
    }
}
