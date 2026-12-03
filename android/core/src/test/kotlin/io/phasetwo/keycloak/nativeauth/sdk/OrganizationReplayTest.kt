package io.phasetwo.keycloak.nativeauth.sdk

import io.phasetwo.keycloak.nativeauth.sdk.challenge.Challenge
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeAnswer
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeError
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeType
import io.phasetwo.keycloak.nativeauth.sdk.challenge.FlowStep
import io.phasetwo.keycloak.nativeauth.sdk.challenge.LoginParameters
import io.phasetwo.keycloak.nativeauth.sdk.challenge.NativeLoginFlow
import io.phasetwo.keycloak.nativeauth.sdk.errors.NativeAuthError
import io.phasetwo.keycloak.nativeauth.sdk.json.get
import io.phasetwo.keycloak.nativeauth.sdk.json.stringValue
import io.phasetwo.keycloak.nativeauth.sdk.logging.Redactor
import io.phasetwo.keycloak.nativeauth.sdk.support.Harness
import io.phasetwo.keycloak.nativeauth.sdk.support.expectError
import io.phasetwo.keycloak.nativeauth.sdk.support.req
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Organizations contract tests (spec/03 §2.1 `account_hint`, §4.20 `organization_select`), replaying
 * `OrganizationIT`'s recorded transcripts (client `demo-native-org`: username, password, then the
 * organization step; olga is in Acme and Globex, omar in one organization, otto in none).
 */
class OrganizationReplayTest {
  private val client = "demo-native-org"
  private val acme = "35e240f1-be7a-4076-823d-48dad9ad681a"
  private val globex = "43ee9a11-94ec-450c-8a51-629285d56206"

  private fun parameters(prompt: String? = null, accountHint: String? = null) =
    LoginParameters(scope = "openid profile", prompt = prompt, deviceName = "OrganizationIT", accountHint = accountHint)

  /** Username and password; returns the flow and the step after the password. */
  private suspend fun signIn(h: Harness, user: String, parameters: LoginParameters): Pair<NativeLoginFlow, FlowStep> {
    val flow = h.sdk.authentication().startLogin(parameters)
    var step = flow.start()
    step = flow.respond(ChallengeAnswer.Username(user), step.require(ChallengeType.Username))
    return flow to flow.respond(ChallengeAnswer.Password("org-password"), step.require(ChallengeType.Password))
  }

  @Test
  fun metadataAdvertisesOrganizationSelect() = runTest {
    val (h, _, _) = Harness.replay(emptyList(), client, metadataFrom = "OrganizationIT.metadataAdvertisesOrganizationSelect")
    assertTrue("organization_select" in h.sdk.metadata().challengeTypesSupported)
  }

  @Test
  fun wireValuesAndClassification() {
    assertEquals(ChallengeType.OrganizationSelect, ChallengeType.fromWire("organization_select"))
    assertEquals("organization_select", ChallengeType.OrganizationSelect.wire)
    assertTrue(ChallengeType.OrganizationSelect.isSupported)
    assertFalse(ChallengeType.OrganizationSelect.isRequiredAction)
  }

  @Test
  fun paramsDecode() {
    val challenge = Challenge.parse(
      j(
        """{"type":"organization_select","id":"e","params":{"organizations":[""" +
          """{"id":"a","name":"acme","display_name":"Acme Inc."},{"id":"g","name":"globex"},{"name":"no-id"}],"active_id":"g"}}""",
      ),
    ).req()
    val params = challenge.organizationSelectParams.req()
    assertEquals(listOf("a", "g"), params.organizations.map { it.id }, "entries without an id are dropped")
    assertEquals("Acme Inc.", params.organizations[0].displayName)
    assertNull(params.organizations[1].displayName)
    assertEquals(listOf("Acme Inc.", "globex"), params.organizations.map { it.title }, "the display name, falling back to the name")
    assertEquals("g", params.activeId)
    assertNull(challenge.pinParams)

    val stale = Challenge.parse(j("""{"type":"organization_select","id":"e","params":{"organizations":[{"id":"a","name":"acme"}],"active_id":"gone"}}""")).req()
    assertNull(stale.organizationSelectParams?.activeId, "an active_id outside the list is not preselected")
    val empty = Challenge.parse(j("""{"type":"organization_select","id":"e"}""")).req().organizationSelectParams.req()
    assertTrue(empty.organizations.isEmpty() && empty.activeId == null)
    assertNull(Challenge.parse(j("""{"type":"pin","id":"p"}""")).req().organizationSelectParams)
  }

  @Test
  fun theAnswerCarriesOrganizationId() {
    assertEquals(listOf("organization_id" to acme), ChallengeAnswer.OrganizationSelect(acme).formFields)
    assertEquals(ChallengeType.OrganizationSelect, ChallengeAnswer.OrganizationSelect(acme).challengeType)
    assertFalse(Redactor.isSensitive("organization_id"), "an organization id is not a secret")
    assertFalse(Redactor.isSensitive("account_hint"))
  }

  @Test
  fun accountHintIsReserved() {
    assertThrows(NativeAuthError::class.java) { NativeLoginFlow.extraFields(mapOf("account_hint" to acme), emptyList()) }
  }

  @Test
  fun olgaPicksAnOrganization() = runTest {
    val (h, transport, t) = Harness.replay(listOf("OrganizationIT.olgaPicksAnOrganization"), client)
    val (flow, afterPassword) = signIn(h, "olga", parameters(prompt = "select_account"))
    assertEquals(1, afterPassword.challenges?.size)
    val challenge = afterPassword.require(ChallengeType.OrganizationSelect)
    assertTrue(challenge.required && challenge.error == null)
    val params = challenge.organizationSelectParams.req()
    assertEquals(listOf(acme to "Acme Inc.", globex to "Globex Corporation"), params.organizations.map { it.id to it.title })
    assertEquals(listOf("acme", "globex"), params.organizations.map { it.name })
    assertNull(params.activeId)

    var step = flow.respond(ChallengeAnswer.OrganizationSelect(""), challenge)
    val missing = step.require(ChallengeType.OrganizationSelect)
    assertEquals(ChallengeError.Code.MISSING_CREDENTIAL, missing.error?.code)
    assertNull(missing.retry, "not a failed attempt")
    assertEquals(2, missing.organizationSelectParams?.organizations?.size)

    step = flow.respond(ChallengeAnswer.OrganizationSelect("not-an-organization"), missing)
    val invalid = step.require(ChallengeType.OrganizationSelect)
    assertEquals(ChallengeError.Code.INVALID_ORGANIZATION, invalid.error?.code)

    step = flow.respond(ChallengeAnswer.OrganizationSelect(globex), invalid)
    val credentials = step.credentials.req("expected tokens, got $step")
    assertEquals(t[0].exchange(7).response.json["access_token"].stringValue, credentials.accessToken)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun olgaSignsInToTheHintedOrganizationWithoutBeingAsked() = runTest {
    val (h, transport, _) = Harness.replay(listOf("OrganizationIT.olgaSignsInToTheHintedOrganizationWithoutBeingAsked"), client)
    val (flow, step) = signIn(h, "olga", parameters(accountHint = acme))
    assertNotNull(step.credentials, "account_hint chooses without a challenge")
    assertEquals(acme, flow.parameters.accountHint)
    assertEquals(0, transport.remaining, "account_hint went out on the initial request only")
  }

  @Test
  fun omarHasOneOrganizationAndIsNotAsked() = runTest {
    val (h, transport, _) = Harness.replay(listOf("OrganizationIT.omarHasOneOrganizationAndIsNotAsked"), client)
    val (_, step) = signIn(h, "omar", parameters(prompt = "select_account"))
    assertNotNull(step.credentials)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun aHintOutsideTheUsersOrganizationsEndsTheLogin() = runTest {
    val (h, transport, _) = Harness.replay(listOf("OrganizationIT.aHintOutsideTheUsersOrganizationsEndsTheLogin"), client)
    val flow = h.sdk.authentication().startLogin(parameters(accountHint = globex))
    var step = flow.start()
    step = flow.respond(ChallengeAnswer.Username("omar"), step.require(ChallengeType.Username))
    val password = step.require(ChallengeType.Password)
    val error = expectError { flow.respond(ChallengeAnswer.Password("org-password"), password) }
    assertEquals(NativeAuthError.Code.ACCESS_DENIED, error.code)
    assertTrue(error.errorDescription.orEmpty().contains("account_hint"))
    assertEquals(NativeLoginFlow.State.FINISHED, flow.currentState)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun ottoHasNoOrganization() = runTest {
    val (h, transport, _) = Harness.replay(listOf("OrganizationIT.ottoHasNoOrganization"), client)
    val flow = h.sdk.authentication().startLogin(parameters(prompt = "select_account"))
    var step = flow.start()
    step = flow.respond(ChallengeAnswer.Username("otto"), step.require(ChallengeType.Username))
    val error = expectError { flow.respond(ChallengeAnswer.Password("org-password"), step.require(ChallengeType.Password)) }
    assertEquals(NativeAuthError.Code.ACCESS_DENIED, error.code)
    assertTrue(error.errorDescription.orEmpty().contains("not a member of any organization"))
    assertEquals(NativeLoginFlow.State.FINISHED, flow.currentState)
    assertEquals(0, transport.remaining)
  }

  @Test
  fun withoutPromptOrHintTheActiveOrganizationStays() = runTest {
    val (h, transport, _) = Harness.replay(listOf("OrganizationIT.withoutPromptOrHintTheActiveOrganizationStays"), client)
    assertNotNull(signIn(h, "olga", parameters(accountHint = globex)).second.credentials)
    assertNotNull(signIn(h, "olga", parameters()).second.credentials, "no prompt and no hint: no challenge")
    assertEquals(0, transport.remaining)
  }

  @Test
  fun anOrganizationAnswerIsRefusedForAnotherType() = runTest {
    val (h, _, _) = Harness.replay(listOf("OrganizationIT.olgaPicksAnOrganization"), client)
    val flow = h.sdk.authentication().startLogin(parameters(prompt = "select_account"))
    val username = flow.start().require(ChallengeType.Username)
    val error = expectError { flow.respond(ChallengeAnswer.OrganizationSelect(acme), username) }
    assertEquals(NativeAuthError.Code.UNSUPPORTED_CHALLENGE, error.code)
  }
}
