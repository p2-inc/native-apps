@file:OptIn(ExperimentalCoroutinesApi::class)

package io.phasetwo.keycloak.nativeauth.sdk.ui

import io.phasetwo.keycloak.nativeauth.sdk.KeycloakNative
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeAnswer
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeType
import io.phasetwo.keycloak.nativeauth.sdk.dpop.DPoPMode
import io.phasetwo.keycloak.nativeauth.sdk.errors.NativeAuthError
import io.phasetwo.keycloak.nativeauth.sdk.passkeys.SavedPassword
import io.phasetwo.keycloak.nativeauth.sdk.passkeys.SavedPasswordPlatform
import io.phasetwo.keycloak.nativeauth.sdk.push.PushProviderRegistration
import io.phasetwo.keycloak.nativeauth.sdk.transport.HttpRequest
import io.phasetwo.keycloak.nativeauth.sdk.transport.HttpResponse
import io.phasetwo.keycloak.nativeauth.sdk.transport.Transport
import java.net.URI
import java.security.MessageDigest
import java.util.Base64
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Twin of `NativeLoginModelTests.swift`: the model behind `NativeLoginScreen` (which entry is shown,
 * switching, submitting, cancelling, terminal errors) plus the Android save-password step. Screens are
 * not rendered; the model is what they bind to.
 */
class NativeLoginModelTest {
  private class Scripted(vararg handlers: (HttpRequest) -> HttpResponse) : Transport {
    private val handlers = ArrayDeque(handlers.toList())
    val sent = mutableListOf<HttpRequest>()

    override suspend fun send(request: HttpRequest): HttpResponse {
      sent += request
      val handler = if (handlers.size > 1) handlers.removeFirst() else handlers.first()
      return handler(request)
    }

    fun field(index: Int, name: String): String? = sent[index].formFields?.firstOrNull { it.first == name }?.second
  }

  private class RecordingPasswords(private val picked: Result<SavedPassword>) : SavedPasswordPlatform {
    val saved = mutableListOf<SavedPassword>()

    override suspend fun pick(): SavedPassword = picked.getOrThrow()

    override suspend fun save(password: SavedPassword) {
      saved += password
    }
  }

  private companion object {
    const val METADATA =
      """{"protocol_version":"1","authorization_challenge_endpoint":"https://idp.example.com/realms/demo/native-auth/challenge","token_endpoint":"https://idp.example.com/realms/demo/protocol/openid-connect/token","passkey":{"rp_id":"idp.example.com"}}"""
    const val USERNAME = """{"type":"username","id":"u","required":true,"params":{"allow_email":true}}"""
    const val PASSWORD = """{"type":"password","id":"p","required":false,"params":{"username_known":true}}"""
    const val TOTP = """{"type":"totp","id":"t","required":false,"params":{"digits":6}}"""
    const val AUTHORIZED = """{"authorization_code":"code","auth_session":"post"}"""

    fun json(status: Int, body: String) = HttpResponse(status, mapOf("Content-Type" to "application/json"), body.toByteArray())

    fun set(vararg challenges: String, session: String = "s", username: String? = "alice") =
      json(403, """{"error":"insufficient_authorization","auth_session":"$session","expires_in":500,"challenges":[${challenges.joinToString(",")}]${username?.let { ""","context":{"username":"$it"}""" } ?: ""}}""")

    fun tokens(): HttpResponse {
      val claims = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"preferred_username":"alice","acr":"1"}""".toByteArray())
      val jwt = "eyJhbGciOiJub25lIn0.$claims."
      return json(200, """{"access_token":"$jwt","token_type":"Bearer","expires_in":300,"refresh_token":"r","id_token":"$jwt","scope":"openid"}""")
    }
  }

  private class Fixture(val kc: KeycloakNative, val model: NativeLoginModel, val transport: Scripted, val results: MutableList<NativeLoginResult>)

  private fun TestScope.fixture(
    vararg handlers: (HttpRequest) -> HttpResponse,
    passwords: SavedPasswordPlatform? = null,
    offerToSavePassword: Boolean = true,
    dpop: DPoPMode = DPoPMode.DISABLED,
    pushRegistration: (suspend () -> PushProviderRegistration)? = null,
    // The test's own dispatcher: a puzzle is solved within advanceUntilIdle().
    captchaContext: CoroutineContext = EmptyCoroutineContext,
  ): Fixture {
    val transport = Scripted(*handlers)
    val kc = KeycloakNative.configure(
      URI("https://idp.example.com/realms/demo"),
      "c",
      KeycloakNative.Options(dpop = dpop, transport = transport, savedPasswordPlatform = passwords),
    )
    val results = mutableListOf<NativeLoginResult>()
    val model = NativeLoginModel(kc, kc.authentication().startLogin(), this, offersToSavePassword = offerToSavePassword, pushRegistration = pushRegistration, captchaContext = captchaContext) { results += it }
    return Fixture(kc, model, transport, results)
  }

  private val NativeLoginModel.selected get() = (state.value.phase as? NativeLoginModel.Phase.Challenges)?.selected

  @Test
  fun startShowsTheFirstSupportedEntryAndSwitchingKeepsTheSet() = runTest {
    val f = fixture({ json(200, METADATA) }, { set("""{"type":"x-vendor-foo","id":"x","required":false}""", PASSWORD, TOTP) })
    f.model.startIfNeeded()
    advanceUntilIdle()
    val phase = f.model.state.value.phase as NativeLoginModel.Phase.Challenges
    assertEquals("unknown types are skipped", ChallengeType.Password, phase.selected.type)
    assertEquals(3, phase.challenges.size)
    assertEquals("alice", phase.context.username)
    f.model.select(phase.challenges.first { it.type == ChallengeType.Totp })
    assertEquals(ChallengeType.Totp, f.model.selected?.type)
  }

  @Test
  fun aFailedEntryIsShownAgainAndSuccessReportsCredentials() = runTest {
    val failedTotp = """{"type":"totp","id":"t","required":false,"error":{"code":"invalid_credential","message":"Invalid code"},"retry":{"remaining":2},"params":{"digits":6}}"""
    val f = fixture({ json(200, METADATA) }, { set(PASSWORD, TOTP) }, { set(PASSWORD, failedTotp, session = "s2") }, { json(200, AUTHORIZED) }, { tokens() })
    f.model.startIfNeeded()
    advanceUntilIdle()
    val totp = (f.model.state.value.phase as NativeLoginModel.Phase.Challenges).challenges.first { it.type == ChallengeType.Totp }
    f.model.submit(ChallengeAnswer.Totp("000000"), totp)
    advanceUntilIdle()
    val failed = f.model.selected!!
    assertEquals("the entry that failed is shown, not the first one", ChallengeType.Totp, failed.type)
    assertEquals(2, failed.retry?.remaining)
    f.model.submit(ChallengeAnswer.Totp("123456"), failed)
    advanceUntilIdle()
    assertTrue(f.results.single() is NativeLoginResult.Authorized)
    assertEquals("000000", f.transport.field(2, "totp"))
  }

  @Test
  fun aSavedPasswordAnswersTheUsernameAndThenThePasswordAndIsNotSavedAgain() = runTest {
    val passwords = RecordingPasswords(Result.success(SavedPassword("alice", "s3cret")))
    val f = fixture({ json(200, METADATA) }, { set(USERNAME, username = null) }, { set(PASSWORD, TOTP, session = "s2") }, { json(200, AUTHORIZED) }, { tokens() }, passwords = passwords)
    f.model.startIfNeeded()
    advanceUntilIdle()
    f.model.useSavedPassword(f.model.selected!!)
    advanceUntilIdle()
    assertTrue(f.results.single() is NativeLoginResult.Authorized)
    assertEquals("alice", f.transport.field(2, "username"))
    assertEquals("the picked password answers the password challenge without a tap", "s3cret", f.transport.field(3, "password"))
    assertTrue("a picked password is already saved", passwords.saved.isEmpty())
  }

  @Test
  fun closingTheSavedPasswordSheetKeepsTheUsernameScreen() = runTest {
    val passwords = RecordingPasswords(Result.failure(NativeAuthError(NativeAuthError.Code.SAVED_PASSWORD_CANCELLED, errorDescription = "closed")))
    val f = fixture({ json(200, METADATA) }, { set(USERNAME, username = null) }, passwords = passwords)
    f.model.startIfNeeded()
    advanceUntilIdle()
    f.model.useSavedPassword(f.model.selected!!)
    advanceUntilIdle()
    assertEquals(ChallengeType.Username, f.model.selected?.type)
    assertNull(f.model.state.value.message)
    assertEquals("nothing is sent when the sheet is closed", 2, f.transport.sent.size)
  }

  @Test
  fun aTypedPasswordIsOfferedForSavingWithTheUsernameAfterSignIn() = runTest {
    val passwords = RecordingPasswords(Result.failure(IllegalStateException("unused")))
    val f = fixture({ json(200, METADATA) }, { set(PASSWORD) }, { json(200, AUTHORIZED) }, { tokens() }, passwords = passwords)
    f.model.startIfNeeded()
    advanceUntilIdle()
    f.model.submit(ChallengeAnswer.Password("typed"), f.model.selected!!)
    advanceUntilIdle()
    assertEquals(listOf(SavedPassword("alice", "typed")), passwords.saved)
    assertTrue(f.results.single() is NativeLoginResult.Authorized)
  }

  @Test
  fun aWrongPasswordIsNeverOfferedAndTheOfferCanBeTurnedOff() = runTest {
    val wrong = """{"type":"password","id":"p","required":true,"error":{"code":"invalid_credential"},"retry":{"remaining":2},"params":{}}"""
    val passwords = RecordingPasswords(Result.failure(IllegalStateException("unused")))
    val f = fixture({ json(200, METADATA) }, { set(PASSWORD, TOTP) }, { set(wrong, TOTP, session = "s2") }, { json(200, AUTHORIZED) }, { tokens() }, passwords = passwords)
    f.model.startIfNeeded()
    advanceUntilIdle()
    f.model.submit(ChallengeAnswer.Password("wrong"), f.model.selected!!)
    advanceUntilIdle()
    val totp = (f.model.state.value.phase as NativeLoginModel.Phase.Challenges).challenges.first { it.type == ChallengeType.Totp }
    f.model.submit(ChallengeAnswer.Totp("123456"), totp)
    advanceUntilIdle()
    assertTrue(f.results.single() is NativeLoginResult.Authorized)
    assertTrue("the rejected password is not saved", passwords.saved.isEmpty())

    val off = RecordingPasswords(Result.failure(IllegalStateException("unused")))
    val g = fixture({ json(200, METADATA) }, { set(PASSWORD) }, { json(200, AUTHORIZED) }, { tokens() }, passwords = off, offerToSavePassword = false)
    g.model.startIfNeeded()
    advanceUntilIdle()
    g.model.submit(ChallengeAnswer.Password("typed"), g.model.selected!!)
    advanceUntilIdle()
    assertTrue(off.saved.isEmpty())
  }

  @Test
  fun terminalErrorsEndTheScreenAndTransientOnesKeepIt() = runTest {
    val f = fixture(
      { json(200, METADATA) },
      { set(PASSWORD, TOTP) },
      { throw NativeAuthError(NativeAuthError.Code.NETWORK_ERROR, errorDescription = "offline", isNetworkError = true, isRetryable = true) },
      { json(403, """{"error":"access_denied","error_description":"Account temporarily locked"}""") },
    )
    f.model.startIfNeeded()
    advanceUntilIdle()
    val password = f.model.selected!!
    f.model.submit(ChallengeAnswer.Password("x"), password)
    advanceUntilIdle()
    assertEquals("a network error is shown inline, the set stays", "offline", f.model.state.value.message)
    assertTrue(f.results.isEmpty())
    f.model.submit(ChallengeAnswer.Password("x"), password)
    advanceUntilIdle()
    assertEquals(NativeAuthError.Code.ACCESS_DENIED, (f.results.single() as NativeLoginResult.Failed).error.code)
  }

  @Test
  fun cancelSendsActionCancelAndReportsCancelled() = runTest {
    val f = fixture({ json(200, METADATA) }, { set(PASSWORD) }, { json(400, """{"error":"invalid_session"}""") })
    f.model.startIfNeeded()
    advanceUntilIdle()
    f.model.cancel()
    advanceUntilIdle()
    assertEquals(NativeLoginResult.Cancelled, f.results.single())
    assertEquals("cancel", f.transport.field(2, "action"))
  }

  private fun pinSet(type: String = "pin", error: String? = null, remaining: Int? = null): HttpResponse {
    val id = if (type == "pin") "pin-exec" else "native-configure-pin"
    val extra = (error?.let { ""","error":{"code":"$it"}""" } ?: "") + (remaining?.let { ""","retry":{"remaining":$it}""" } ?: "")
    return set("""{"type":"$type","id":"$id","required":true$extra,"params":{"length":6}}""")
  }

  @Test
  fun aWrongPinStaysOnThePinAndALockedPinOnlyOffersCancel() = runTest {
    val f = fixture(
      { json(200, METADATA) },
      { pinSet() },
      { pinSet(error = "invalid_credential", remaining = 1) },
      { pinSet(error = "credential_locked", remaining = 0) },
      { json(400, """{"error":"invalid_session"}""") },
    )
    f.model.startIfNeeded()
    advanceUntilIdle()
    val pin = f.model.selected!!
    assertEquals(ChallengeType.Pin, pin.type)
    assertEquals(6, pin.pinParams?.length)
    f.model.submit(ChallengeAnswer.Pin("000000"), pin)
    advanceUntilIdle()
    val wrong = f.model.selected!!
    assertEquals(1, wrong.retry?.remaining)
    assertTrue(!wrong.isLocked && pinErrorText(wrong.error?.code) == R.string.nl_pin_incorrect)
    f.model.submit(ChallengeAnswer.Pin("111111"), wrong)
    advanceUntilIdle()
    val locked = f.model.selected!!
    assertTrue(locked.isLocked && locked.retry?.remaining == 0)
    f.model.cancel()
    advanceUntilIdle()
    assertEquals(NativeLoginResult.Cancelled, f.results.single())
    assertEquals(listOf("000000", "111111"), (2..3).map { f.transport.field(it, "pin") })
  }

  @Test
  fun setPinAnswersBothFieldsAndItsErrorsAreLocalized() = runTest {
    val f = fixture({ json(200, METADATA) }, { pinSet("pin_setup") }, { pinSet("pin_setup", error = "weak_pin") })
    f.model.startIfNeeded()
    advanceUntilIdle()
    val setup = f.model.selected!!
    assertEquals(ChallengeType.PinSetup, setup.type)
    assertEquals(6, setup.pinSetupParams?.length)
    f.model.submit(ChallengeAnswer.PinSetup("135790", "135790"), setup)
    advanceUntilIdle()
    assertEquals("weak_pin", f.model.selected?.error?.code)
    assertEquals(listOf("135790", "135790", "pin_setup"), listOf(f.transport.field(2, "pin"), f.transport.field(2, "pin_confirm"), f.transport.field(2, "challenge_type")))
    assertEquals(R.string.nl_pin_mismatch, pinErrorText("pin_mismatch"))
    assertEquals(R.string.nl_pin_weak, pinErrorText("weak_pin"))
    assertEquals(R.string.nl_pin_invalid_format, pinErrorText("invalid_format"))
    assertNull("unknown codes keep the server's message", pinErrorText("x-other"))
  }

  @Test
  fun organizationSelectPreselectsTheActiveOneAndAnswersWithItsId() = runTest {
    fun orgSet(error: String? = null) = set(
      """{"type":"organization_select","id":"org-exec","required":true${error?.let { ""","error":{"code":"$it"}""" } ?: ""},""" +
        """"params":{"organizations":[{"id":"a1","name":"acme","display_name":"Acme Inc."},{"id":"g1","name":"globex"}],"active_id":"g1"}}""",
    )
    val f = fixture({ json(200, METADATA) }, { orgSet() }, { orgSet(error = "invalid_organization") }, { json(200, AUTHORIZED) }, { tokens() })
    f.model.startIfNeeded()
    advanceUntilIdle()
    val choose = f.model.selected!!
    assertEquals(ChallengeType.OrganizationSelect, choose.type)
    val params = choose.organizationSelectParams!!
    assertEquals(listOf("Acme Inc.", "globex"), params.organizations.map { it.title })
    assertEquals("g1", params.activeId)
    f.model.submit(ChallengeAnswer.OrganizationSelect("x"), choose)
    advanceUntilIdle()
    val invalid = f.model.selected!!
    assertEquals(R.string.nl_org_invalid, organizationErrorText(invalid.error?.code))
    f.model.submit(ChallengeAnswer.OrganizationSelect("a1"), invalid)
    advanceUntilIdle()
    assertTrue(f.results.single() is NativeLoginResult.Authorized)
    assertEquals(listOf("x", "a1"), (2..3).map { f.transport.field(it, "organization_id") })
    assertEquals("organization_select", f.transport.field(3, "challenge_type"))
    assertEquals(R.string.nl_org_choose_one, organizationErrorText("missing_credential"))
    assertNull("unknown codes keep the server's message", organizationErrorText("x-other"))
  }

  @Test
  fun aMagicLinkIsSentThenPolledUntilItIsOpened() = runTest {
    fun linkSet(sent: Boolean, error: String? = null) = set(
      PASSWORD,
      """{"type":"magic_link","id":"ml","required":false,"label":"Email me a sign-in link"${error?.let { ""","error":{"code":"$it","message":"m"}""" } ?: ""},""" +
        """"params":{"sent":$sent,"email_masked":"b***@example.com","poll_interval":2""" +
        (if (sent) ""","status":"pending","expires_at":1900000600,"resend_allowed_at":1900000030""" else "") + "}}",
    )
    val f = fixture(
      { json(200, METADATA) }, { linkSet(sent = false) }, { linkSet(sent = true) }, { linkSet(sent = true, error = "resend_too_soon") },
      { linkSet(sent = true) }, { json(200, AUTHORIZED) }, { tokens() },
    )
    f.model.startIfNeeded()
    advanceUntilIdle()
    assertEquals("the link is another way in", ChallengeType.Password, f.model.selected?.type)
    val phase = f.model.state.value.phase as NativeLoginModel.Phase.Challenges
    val link = phase.challenges.first { it.type == ChallengeType.MagicLink }
    f.model.select(link)
    assertEquals(R.string.nl_magic_link_send, magicLinkSendText(pending = false, wait = 0))

    f.model.submit(ChallengeAnswer.MagicLinkSend, link)
    advanceUntilIdle()
    val sent = f.model.selected!!
    assertEquals("the link stays on screen while waiting", ChallengeType.MagicLink, sent.type)
    assertTrue(sent.magicLinkParams!!.isPending)
    assertEquals(R.string.nl_magic_link_send_another, magicLinkSendText(pending = true, wait = 0))
    assertEquals(R.string.nl_magic_link_send_another_in, magicLinkSendText(pending = true, wait = 12))

    f.model.submit(ChallengeAnswer.MagicLinkSend, sent)
    advanceUntilIdle()
    val tooSoon = f.model.selected!!
    assertEquals(R.string.nl_magic_link_too_soon, magicLinkErrorText(tooSoon.error?.code))
    assertTrue("the first link still works", tooSoon.magicLinkParams!!.isPending)

    f.model.submit(ChallengeAnswer.MagicLinkPoll, tooSoon)
    advanceUntilIdle()
    assertEquals(ChallengeType.MagicLink, f.model.selected?.type)
    assertTrue(f.results.isEmpty())
    f.model.submit(ChallengeAnswer.MagicLinkPoll, f.model.selected!!)
    advanceUntilIdle()
    assertTrue(f.results.single() is NativeLoginResult.Authorized)
    assertEquals(listOf("resend", "resend", "poll", "poll"), (2..5).map { f.transport.field(it, "action") })
    assertEquals("magic_link", f.transport.field(5, "challenge_type"))
    assertEquals(R.string.nl_magic_link_expired, magicLinkErrorText("expired"))
    assertNull("unknown codes keep the server's message", magicLinkErrorText("x-other"))
  }

  /** A `captcha` set (spec/03 §4.22) whose SHA-256 puzzle is solved by [number] (none when negative). */
  private fun captchaSet(number: Long, salt: String, maxNumber: Long = 1000, vendor: String = "altcha", error: String? = null): HttpResponse {
    val challenge = MessageDigest.getInstance("SHA-256").digest((salt + number).toByteArray()).joinToString("") { "%02x".format(it) }
    return set(
      """{"type":"captcha","id":"cap","required":true,"label":"Verify that you are not a bot"${error?.let { ""","error":{"code":"$it","message":"m"}""" } ?: ""},""" +
        """"params":{"vendor":"$vendor","algorithm":"SHA-256","challenge":"$challenge","salt":"$salt","maxnumber":$maxNumber,"signature":"sig"}}""",
      username = null,
    )
  }

  /** The numbers of the `payload` answers sent so far. */
  private fun Scripted.sentNumbers(): List<Long> = sent.mapNotNull { request -> request.formFields?.firstOrNull { it.first == "payload" }?.second }.map { payload ->
    Regex(""""number":(\d+)""").find(String(Base64.getDecoder().decode(payload)))!!.groupValues[1].toLong()
  }

  @Test
  fun aCaptchaIsSolvedByItselfAndARefusedAnswerIsSolvedAgain() = runTest {
    val f = fixture(
      { json(200, METADATA) },
      { captchaSet(7, "first?max=1000&") },
      { captchaSet(912, "fresh?max=1000&", error = "invalid_captcha") },
      { set(USERNAME, username = null) },
    )
    f.model.startIfNeeded()
    advanceUntilIdle()
    assertEquals(ChallengeType.Username, f.model.selected?.type)
    val state = f.model.state.value
    assertTrue(!state.isVerifying && !state.isSubmitting && state.message == null)
    assertEquals("the fresh puzzle after invalid_captcha is solved again", listOf(7L, 912L), f.transport.sentNumbers())
    assertEquals("captcha", f.transport.field(2, "challenge_type"))
    assertTrue(f.results.isEmpty())
  }

  @Test
  fun theCaptchaLimitsEndTheView() = runTest {
    for ((status, code) in listOf(403 to "access_denied", 429 to "slow_down", 500 to "server_error")) {
      val f = fixture(
        { json(200, METADATA) },
        { captchaSet(3, "s&") },
        { HttpResponse(status, mapOf("Content-Type" to "application/json", "Retry-After" to "30"), """{"error":"$code","error_description":"limit"}""".toByteArray()) },
      )
      f.model.startIfNeeded()
      advanceUntilIdle()
      val error = (f.results.single() as NativeLoginResult.Failed).error
      assertEquals(code, error.code)
      assertTrue(!f.model.state.value.isVerifying)
      if (code == "slow_down") assertEquals(30.0, error.retryAfter)
    }
  }

  @Test
  fun anUnsolvablePuzzleStaysWithTryAgainAndAnUnsupportedVendorIsNotAnswered() = runTest {
    val f = fixture({ json(200, METADATA) }, { captchaSet(-1, "s&", maxNumber = 10) }, { captchaSet(3, "s&") }, { set(USERNAME, username = null) })
    f.model.startIfNeeded()
    advanceUntilIdle()
    assertEquals(ChallengeType.Captcha, f.model.selected?.type)
    assertTrue("captcha_failed is shown, the set stays", f.model.state.value.message?.contains("no solution") == true)
    assertTrue(!f.model.state.value.isVerifying && f.results.isEmpty() && f.transport.sent.size == 2)
    // "Try again" on the screen.
    f.model.solveCaptcha(f.model.selected!!)
    advanceUntilIdle()
    assertEquals(ChallengeType.Captcha, f.model.selected?.type)

    val other = fixture({ json(200, METADATA) }, { captchaSet(3, "s&", vendor = "hcaptcha") })
    other.model.startIfNeeded()
    advanceUntilIdle()
    assertEquals(ChallengeType.Captcha, other.model.selected?.type)
    assertNull(other.model.selected?.captchaParams?.puzzle)
    assertTrue("nothing is sent for a vendor this SDK cannot solve", !other.model.state.value.isVerifying && other.transport.sent.size == 2)
  }

  @Test
  fun cancelStopsTheSearch() = runTest {
    val f = fixture(
      { json(200, METADATA) },
      // No number up to 2^31 matches: only cancel() ends the search.
      { captchaSet(-1, "s&", maxNumber = Int.MAX_VALUE.toLong()) },
      { json(400, """{"error":"invalid_session","error_description":"cancelled"}""") },
      captchaContext = Dispatchers.Default,
    )
    f.model.startIfNeeded()
    advanceUntilIdle()
    assertTrue("the puzzle is being solved", f.model.state.value.isVerifying)
    f.model.cancel()
    assertTrue(!f.model.state.value.isVerifying)
    advanceUntilIdle()
    assertEquals(NativeLoginResult.Cancelled, f.results.single())
    assertEquals(3, f.transport.sent.size)
    assertEquals("cancel", f.transport.field(2, "action"))
    assertTrue(f.transport.sentNumbers().isEmpty())
  }

  @Test
  fun captchaErrorsAreLocalized() {
    assertEquals(R.string.nl_captcha_failed_retrying, captchaErrorText("invalid_captcha"))
    assertEquals(R.string.nl_captcha_failed_retrying, captchaErrorText("missing_credential"))
    assertEquals(R.string.nl_captcha_expired_retrying, captchaErrorText("expired"))
    assertNull(captchaErrorText(null))
    assertNull("unknown codes keep the server's message", captchaErrorText("x-other"))
  }

  @Test
  fun everyStringHasAGermanTranslation() {
    fun names(dir: String): Set<String> =
      Regex("""<(?:string|plurals) name="([a-z_]+)"""").findAll(java.io.File("src/main/res/$dir/strings.xml").readText()).map { it.groupValues[1] }.toSet()
    val english = names("values")
    assertTrue(english.containsAll(listOf("nl_use_pin", "nl_pin_title", "nl_pin_locked", "nl_pin_weak", "nl_delete", "nl_org_title", "nl_org_invalid", "nl_magic_link_title", "nl_email_me_link", "nl_captcha_verifying", "nl_try_again")))
    assertEquals(emptySet<String>(), english - names("values-de"))
  }

  @Test
  fun redirectToWebBecomesItsOwnPhase() = runTest {
    val f = fixture(
      { json(200, METADATA) },
      { json(403, """{"error":"redirect_to_web","request_uri":"urn:ietf:params:oauth:request_uri:x","expires_in":60,"redirect_uri":"demoapp://auth/callback","state":"st","reason":"required_action:UPDATE_PROFILE"}""") },
    )
    f.model.startIfNeeded()
    advanceUntilIdle()
    val phase = f.model.state.value.phase as NativeLoginModel.Phase.RedirectToWeb
    assertEquals("required_action:UPDATE_PROFILE", phase.request.reason)
  }

  @Test
  fun pushEnrollmentSignsWithTheDPoPKeyRegistersTheFcmTokenAndIsStoredOnceAccepted() = runTest {
    val b64 = { text: String -> Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray()) }
    val enrollmentToken = "eyJhbGciOiJub25lIn0." + b64("""{"sub":"u-1","username":"judy","enrollmentId":"e-1","nonce":"n-1","exp":4102444800}""") + "."
    val enroll = """{"type":"push_enrollment","id":"native-push-enroll","required":true,"params":{"enrollment_token":"$enrollmentToken","device_api_base":"https://idp.example.com/realms/demo/push-mfa","user_id":"u-1"}}"""
    val f = fixture(
      { json(200, METADATA) }, { set(enroll) }, { json(200, AUTHORIZED) }, { tokens() },
      dpop = DPoPMode.SOFTWARE,
      pushRegistration = { PushProviderRegistration("fcm", "fcm-token-1") },
    )
    f.model.startIfNeeded()
    advanceUntilIdle()
    assertEquals(ChallengeType.PushEnrollment, f.model.selected?.type)
    f.model.enrollPush(f.model.selected!!, "Judy's Pixel")
    advanceUntilIdle()
    assertTrue(f.results.single() is NativeLoginResult.Authorized)
    val claims = String(Base64.getUrlDecoder().decode(f.transport.field(2, "token")!!.split('.')[1]))
    for (expected in listOf("\"deviceType\":\"android\"", "\"pushProviderType\":\"fcm\"", "\"pushProviderId\":\"fcm-token-1\"", "\"enrollmentId\":\"e-1\"", "\"deviceLabel\":\"Judy's Pixel\"")) {
      assertTrue("$expected in $claims", claims.contains(expected))
    }
    val enrollment = f.kc.push().enrollment()!!
    assertEquals("u-1" to "judy", enrollment.userId to enrollment.username)
    assertEquals("fcm-token-1", enrollment.pushProviderId)
    assertEquals(f.kc.dpopKeyThumbprint(), enrollment.keyThumbprint)
  }

  @Test
  fun aRefusedPushEnrollmentIsNotStored() = runTest {
    val enrollmentToken = "eyJhbGciOiJub25lIn0." + Base64.getUrlEncoder().withoutPadding().encodeToString("""{"sub":"u-1","enrollmentId":"e-1","nonce":"n-1"}""".toByteArray()) + "."
    val enroll = """{"type":"push_enrollment","id":"native-push-enroll","required":true,"params":{"enrollment_token":"$enrollmentToken"}}"""
    val refused = """{"type":"push_enrollment","id":"native-push-enroll","required":true,"error":{"code":"invalid_credential"},"params":{"enrollment_token":"$enrollmentToken"}}"""
    val f = fixture({ json(200, METADATA) }, { set(enroll) }, { set(refused, session = "s2") }, dpop = DPoPMode.SOFTWARE)
    f.model.startIfNeeded()
    advanceUntilIdle()
    f.model.enrollPush(f.model.selected!!, "x")
    advanceUntilIdle()
    assertEquals("invalid_credential", f.model.selected?.error?.code)
    assertNull(f.kc.push().enrollment())
    val claims = String(Base64.getUrlDecoder().decode(f.transport.field(2, "token")!!.split('.')[1]))
    assertTrue("no registration: none", claims.contains("\"pushProviderType\":\"none\"") && !claims.contains("pushProviderId"))
  }
}
