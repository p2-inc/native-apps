package io.phasetwo.keycloak.nativeauth.sdk

import io.phasetwo.keycloak.nativeauth.sdk.challenge.Challenge
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeAnswer
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeError
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeType
import io.phasetwo.keycloak.nativeauth.sdk.challenge.FlowContext
import io.phasetwo.keycloak.nativeauth.sdk.challenge.FlowStep
import io.phasetwo.keycloak.nativeauth.sdk.challenge.MagicLinkParams
import io.phasetwo.keycloak.nativeauth.sdk.challenge.NativeLoginFlow
import io.phasetwo.keycloak.nativeauth.sdk.challenge.pollMagicLink
import io.phasetwo.keycloak.nativeauth.sdk.challenge.waitingMagicLink
import io.phasetwo.keycloak.nativeauth.sdk.errors.NativeAuthError
import io.phasetwo.keycloak.nativeauth.sdk.json.get
import io.phasetwo.keycloak.nativeauth.sdk.json.stringValue
import io.phasetwo.keycloak.nativeauth.sdk.support.Harness
import io.phasetwo.keycloak.nativeauth.sdk.support.expectError
import io.phasetwo.keycloak.nativeauth.sdk.support.first
import io.phasetwo.keycloak.nativeauth.sdk.support.req
import io.phasetwo.keycloak.nativeauth.sdk.support.types
import java.time.Instant
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Magic-link extension contract tests (spec/03 §4.21), replaying `MagicLinkIT`'s recorded transcripts
 * (client `demo-native-magic-link`: username, then the password or a link emailed to b***@example.com;
 * the IT opens the link in Mailpit between two polls). `theLinkWorksOnlyOnce` is not replayed: it ends
 * at the authorization code. Twin of `MagicLinkReplayTests.swift`.
 */
class MagicLinkReplayTest {
  private val client = "demo-native-magic-link"
  private val metadataTranscript = "MagicLinkIT.metadataAdvertisesMagicLink"
  private val itParameters = TranscriptReplayTest.IT_PARAMETERS

  /** When the IT sent the link (the token's `iat`): `expires_at` and `resend_allowed_at` are ahead. */
  private val sentAt = Instant.ofEpochSecond(1_796_274_313)

  private fun replay(name: String, range: IntRange? = null) = Harness.replay(listOf(name), client, metadataFrom = metadataTranscript, range = range)

  /** bob's username; the server then offers his password or a link. */
  private suspend fun identify(h: Harness): Pair<NativeLoginFlow, Challenge> {
    val flow = h.sdk.authentication().startLogin(itParameters)
    val username = flow.start().challenges.req().first(ChallengeType.Username).req()
    val step = flow.respond(ChallengeAnswer.Username("bob"), username)
    assertEquals(listOf("password", "magic_link"), step.challenges.req().types())
    return flow to step.challenges.req().first(ChallengeType.MagicLink).req()
  }

  private suspend fun send(flow: NativeLoginFlow, link: Challenge): Challenge =
    flow.respond(ChallengeAnswer.MagicLinkSend, link).challenges.req().first(ChallengeType.MagicLink).req()

  private fun isWaiting(step: FlowStep) = waitingMagicLink(step) != null

  /** Records the requested waits instead of sleeping. */
  private class Sleeps {
    val durations = mutableListOf<Duration>()
    val sleep: suspend (Duration) -> Unit = { durations += it }
  }

  @Test
  fun metadataAdvertisesMagicLink() = runTest {
    val (h, _, _) = Harness.replay(emptyList(), client, metadataFrom = metadataTranscript)
    assertTrue("magic_link" in h.sdk.metadata().challengeTypesSupported)
  }

  @Test
  fun wireValuesAndClassification() {
    assertEquals(ChallengeType.MagicLink, ChallengeType.fromWire("magic_link"))
    assertEquals("magic_link", ChallengeType.MagicLink.wire)
    assertTrue(ChallengeType.MagicLink.isSupported)
    assertFalse(ChallengeType.MagicLink.isRequiredAction)
  }

  @Test
  fun paramsDecode() {
    val sent = Challenge.parse(
      j(
        """{"type":"magic_link","id":"m","params":{"sent":true,"status":"pending","email_masked":"b***@example.com",""" +
          """"poll_interval":2,"expires_at":1796274912,"resend_allowed_at":1796274317}}""",
      ),
    ).req()
    val params = sent.magicLinkParams.req()
    assertTrue(params.sent && params.isPending)
    assertEquals(MagicLinkParams.Status.PENDING, params.status)
    assertEquals("b***@example.com", params.emailMasked)
    assertEquals(2, params.pollInterval)
    assertEquals(Instant.ofEpochSecond(1_796_274_912), params.expiresAt)
    assertEquals(Instant.ofEpochSecond(1_796_274_317), params.resendAllowedAt)
    assertEquals(4.seconds, params.resendWait(sentAt))
    assertEquals(Duration.ZERO, params.resendWait(Instant.ofEpochSecond(1_796_274_400)))
    assertFalse(params.isExpired(sentAt))
    assertTrue(params.isExpired(Instant.ofEpochSecond(1_796_274_912)))
    assertNull(sent.pushParams)
    assertNull(sent.otpParams)

    val bare = Challenge.parse(j("""{"type":"magic_link","id":"m","params":{"poll_interval":0}}""")).req().magicLinkParams.req()
    assertFalse(bare.sent || bare.isPending)
    assertEquals(1, bare.pollInterval, "the interval is at least a second")
    assertNull(bare.status)
    assertFalse(bare.isExpired())
    assertEquals(Duration.ZERO, bare.resendWait())
    assertEquals(3, Challenge.parse(j("""{"type":"magic_link","id":"m"}""")).req().magicLinkParams?.pollInterval, "poll_interval defaults to 3")
    assertNull(Challenge.parse(j("""{"type":"push","id":"p"}""")).req().magicLinkParams)
  }

  @Test
  fun answersEncodeAsResendAndPoll() {
    assertEquals(listOf("action" to "resend"), ChallengeAnswer.MagicLinkSend.formFields)
    assertEquals(listOf("action" to "poll"), ChallengeAnswer.MagicLinkPoll.formFields)
    assertEquals(ChallengeType.MagicLink, ChallengeAnswer.MagicLinkSend.challengeType)
    assertEquals(ChallengeType.MagicLink, ChallengeAnswer.MagicLinkPoll.challengeType)
  }

  @Test
  fun bobSendsALinkPollsAndIsSignedInOnceItIsOpened() = runTest {
    val (h, transport, t) = replay("MagicLinkIT.bobSignsInWithTheEmailedLink")
    val (flow, link) = identify(h)
    assertEquals("Email me a sign-in link", link.label)
    assertFalse(link.required)
    val offered = link.magicLinkParams.req()
    assertFalse(offered.sent || offered.isPending)
    assertEquals("b***@example.com", offered.emailMasked)
    assertEquals(2, offered.pollInterval)

    var step = flow.respond(ChallengeAnswer.MagicLinkSend, link)
    val sent = step.challenges.req().first(ChallengeType.MagicLink).req()
    val params = sent.magicLinkParams.req()
    assertTrue(params.isPending && params.status == MagicLinkParams.Status.PENDING && sent.error == null)
    assertEquals(Instant.ofEpochSecond(1_796_274_912), params.expiresAt)
    assertEquals(Instant.ofEpochSecond(1_796_274_317), params.resendAllowedAt)

    step = flow.respond(ChallengeAnswer.MagicLinkPoll, sent)
    val waiting = step.challenges.req().first(ChallengeType.MagicLink).req()
    assertNull(waiting.error)
    assertTrue(waiting.magicLinkParams.req().isPending)

    step = flow.respond(ChallengeAnswer.MagicLinkPoll, waiting)
    val credentials = step.credentials.req("expected tokens, got $step")
    assertEquals(t[0].exchange(6).response.json["access_token"].stringValue, credentials.accessToken)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun pollMagicLinkWaitsOnPollIntervalUntilTheLinkIsOpened() = runTest {
    val (h, transport, t) = replay("MagicLinkIT.bobSignsInWithTheEmailedLink")
    val (flow, link) = identify(h)
    val sent = send(flow, link)
    val sleeps = Sleeps()
    var waited = 0
    val step = flow.pollMagicLink(sent, onWaiting = { assertTrue(isWaiting(it)); waited += 1 }, sleep = sleeps.sleep, now = { sentAt })
    assertEquals(t[0].exchange(6).response.json["access_token"].stringValue, step.credentials?.accessToken)
    assertEquals(listOf(2.seconds, 2.seconds), sleeps.durations, "one poll_interval before each poll")
    assertEquals(1, waited, "the first poll found the link unopened")
    assertEquals(2, transport.sent.count { request -> request.formFields.orEmpty().contains("action" to "poll") })
    assertEquals(0, transport.remaining)
  }

  @Test
  fun pollMagicLinkStopsWhenCancelled() = runTest {
    val (h, transport, _) = replay("MagicLinkIT.bobSignsInWithTheEmailedLink", range = 1..3)
    val (flow, link) = identify(h)
    val sent = send(flow, link)
    val before = transport.sent.size
    val job = launch { flow.pollMagicLink(sent, sleep = { delay(it * 60) }, now = { sentAt }) }
    yield() // the poll starts and waits on poll_interval
    job.cancel()
    job.join()
    assertTrue(job.isCancelled)
    assertEquals(before, transport.sent.size, "no poll after cancelling")
    assertTrue(flow.pendingChallenges.any { it.type == ChallengeType.MagicLink }, "the set stays: send again or pick another way")
  }

  @Test
  fun pollMagicLinkSendsALastPollAtOnceAfterExpiresAt() = runTest {
    // The recorded first poll still finds the link pending; past expires_at it is returned as is.
    val (h, transport, _) = replay("MagicLinkIT.bobSignsInWithTheEmailedLink", range = 1..4)
    val (flow, link) = identify(h)
    val sent = send(flow, link)
    val sleeps = Sleeps()
    val step = flow.pollMagicLink(sent, sleep = sleeps.sleep, now = { Instant.ofEpochSecond(1_796_274_913) })
    assertTrue(sleeps.durations.isEmpty(), "no wait once the link has expired")
    assertTrue(isWaiting(step))
    assertEquals(0, transport.remaining)
  }

  @Test
  fun pollMagicLinkNeedsASentLink() = runTest {
    val (h, transport, _) = replay("MagicLinkIT.pollingBeforeALinkWasSentIsExpired", range = 1..2)
    val (flow, link) = identify(h)
    assertEquals(NativeAuthError.Code.INVALID_PARAMETER, expectError { flow.pollMagicLink(link) }.code)
    val password = flow.pendingChallenges.first(ChallengeType.Password).req()
    assertEquals(NativeAuthError.Code.INVALID_PARAMETER, expectError { flow.pollMagicLink(password) }.code)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun aPollBeforeAnyLinkWasSentIsExpired() = runTest {
    val (h, transport, _) = replay("MagicLinkIT.pollingBeforeALinkWasSentIsExpired")
    val (flow, link) = identify(h)
    val step = flow.respond(ChallengeAnswer.MagicLinkPoll, link)
    val expired = step.challenges.req().first(ChallengeType.MagicLink).req()
    assertEquals(ChallengeError(ChallengeError.Code.EXPIRED, "No sign-in link is pending; request a new one"), expired.error)
    assertNull(expired.retry)
    assertFalse(expired.magicLinkParams.req().sent || expired.magicLinkParams.req().isPending)
    assertFalse(isWaiting(step), "expired ends a poll loop")
    assertEquals(0, transport.remaining)
  }

  @Test
  fun anotherLinkWaitsForResendAllowedAt() = runTest {
    val (h, transport, _) = replay("MagicLinkIT.anotherLinkWaitsForTheCooldown")
    val (flow, link) = identify(h)
    val sent = send(flow, link)
    assertEquals(4.seconds, sent.magicLinkParams.req().resendWait(sentAt))
    val step = flow.respond(ChallengeAnswer.MagicLinkSend, sent)
    val again = step.challenges.req().first(ChallengeType.MagicLink).req()
    assertEquals(ChallengeError(ChallengeError.Code.RESEND_TOO_SOON, "Wait before requesting another link"), again.error)
    assertTrue(again.magicLinkParams.req().isPending, "the first link still works")
    assertTrue(isWaiting(step), "polling goes on after resend_too_soon")
    assertEquals(0, transport.remaining)
  }

  @Test
  fun aMagicLinkAnswerIsRefusedForAnotherType() = runTest {
    val (h, _, _) = replay("MagicLinkIT.bobSignsInWithTheEmailedLink")
    val flow = h.sdk.authentication().startLogin(itParameters)
    val username = flow.start().challenges.req().first(ChallengeType.Username).req()
    assertEquals(NativeAuthError.Code.UNSUPPORTED_CHALLENGE, expectError { flow.respond(ChallengeAnswer.MagicLinkPoll, username) }.code)
  }

  @Test
  fun aSetWithAnotherErrorIsNotWaiting() {
    val set = FlowStep.Challenges(
      listOf(Challenge.parse(j("""{"type":"magic_link","id":"m","error":{"code":"expired"},"params":{"sent":true}}""")).req()),
      FlowContext(null),
    )
    assertNull(waitingMagicLink(set))
    assertNotNull(waitingMagicLink(set.copy(challenges = listOf(Challenge.parse(j("""{"type":"magic_link","id":"m","params":{"sent":true}}""")).req()))))
  }
}
