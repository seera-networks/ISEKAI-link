package tools.isekai.portalclient

import android.app.Application
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes

/**
 * UI text for code that is not composable: status lines set from a coroutine,
 * notifications, error text (ISK-263). Composables use `stringResource`.
 *
 * English is in res/values/strings.xml and Japanese in res/values-ja; Android
 * picks by the phone's language, English otherwise. A line already on screen
 * keeps its language until it is next set, and a change of the phone's
 * language recreates the activity anyway.
 *
 * What the core (Rust) says, such as an error's own message, stays English.
 */
internal object UiText {
    lateinit var app: Application

    /** False in a plain JVM unit test, where there is no Application. */
    val ready: Boolean get() = ::app.isInitialized
}

internal fun tr(@StringRes id: Int, vararg args: Any): String = UiText.app.getString(id, *args)

internal fun trPlural(@PluralsRes id: Int, count: Int, vararg args: Any): String =
    UiText.app.resources.getQuantityString(id, count, *args)

/** [tr], or [fallback] where there are no resources (a JVM unit test). */
internal fun trOr(@StringRes id: Int, fallback: String): String = if (UiText.ready) tr(id) else fallback
