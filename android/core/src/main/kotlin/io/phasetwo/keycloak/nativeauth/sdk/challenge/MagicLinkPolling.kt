package io.phasetwo.keycloak.nativeauth.sdk.challenge

import io.phasetwo.keycloak.nativeauth.sdk.errors.NativeAuthError
import java.time.Instant
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive

/**
 * Waits for the user to open the emailed sign-in link (spec/03 §4.21): answers
 * [ChallengeAnswer.MagicLinkPoll] every `pollInterval` seconds while the link is pending and returns the
 * first step that is not "still waiting": [FlowStep.Authorized] (or the next challenge set) once the link
 * was opened, the set with `expired` when the link expired, or whatever else the server answered.
 *
 * - [challenge] must be a `magic_link` challenge whose link was sent ([MagicLinkParams.isPending]),
 *   typically the one returned by [ChallengeAnswer.MagicLinkSend]; otherwise this throws
 *   `invalid_parameter` without sending anything. A `resend_too_soon` error on it does not matter: the
 *   link already sent still works.
 * - Each poll uses the interval and challenge of the latest response. Once `expiresAt` has passed by the
 *   local clock the next poll is sent at once and is the last one: its answer (normally `expired`) is
 *   returned.
 * - Cancel the calling coroutine to stop: the wait ends with a `CancellationException` and no further
 *   poll is sent. The flow keeps its pending set, so the user can send another link or pick another way.
 * - [onWaiting] receives each "still pending" step, e.g. to refresh the screen with its challenge.
 * - [sleep] and [now] are for tests.
 */
public suspend fun LoginFlow.pollMagicLink(
  challenge: Challenge,
  onWaiting: suspend (FlowStep) -> Unit = {},
  sleep: suspend (Duration) -> Unit = { delay(it) },
  now: () -> Instant = Instant::now,
): FlowStep {
  var params = challenge.magicLinkParams?.takeIf { it.isPending }
    ?: throw NativeAuthError(
      NativeAuthError.Code.INVALID_PARAMETER,
      errorDescription = "pollMagicLink needs a magic_link challenge whose link was sent (answer MagicLinkSend first)",
    )
  var current = challenge
  while (true) {
    val lastPoll = params.isExpired(now())
    if (!lastPoll) sleep(params.pollInterval.seconds)
    currentCoroutineContext().ensureActive()
    val step = respond(ChallengeAnswer.MagicLinkPoll, current)
    val next = if (lastPoll) null else waitingMagicLink(step)
    val nextParams = next?.magicLinkParams ?: return step
    onWaiting(step)
    current = next
    params = nextParams
  }
}

/** The `magic_link` challenge of [step] when it still waits for its link to be opened, else `null`. */
internal fun waitingMagicLink(step: FlowStep): Challenge? =
  step.challenges?.firstOrNull { it.type == ChallengeType.MagicLink }?.takeIf { link ->
    link.magicLinkParams?.isPending == true && (link.error == null || link.error.code == ChallengeError.Code.RESEND_TOO_SOON)
  }
