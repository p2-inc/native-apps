package io.phasetwo.keycloak.nativeauth.reactnative

import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import io.phasetwo.keycloak.nativeauth.sdk.KeycloakNative
import io.phasetwo.keycloak.nativeauth.sdk.android.CredentialManagerPasskeyPlatform
import io.phasetwo.keycloak.nativeauth.sdk.android.CredentialManagerSavedPasswordPlatform
import io.phasetwo.keycloak.nativeauth.sdk.android.KeystoreDPoPKeys
import io.phasetwo.keycloak.nativeauth.sdk.android.KeystoreSecureStore
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeType
import io.phasetwo.keycloak.nativeauth.sdk.challenge.FlowStep
import io.phasetwo.keycloak.nativeauth.sdk.challenge.NativeLoginFlow
import io.phasetwo.keycloak.nativeauth.sdk.challenge.RedirectToWebRequest
import io.phasetwo.keycloak.nativeauth.sdk.challenge.ChallengeAnswer
import io.phasetwo.keycloak.nativeauth.sdk.challenge.solveCaptcha
import io.phasetwo.keycloak.nativeauth.sdk.errors.NativeAuthError
import io.phasetwo.keycloak.nativeauth.sdk.push.PushApprovalAction
import io.phasetwo.keycloak.nativeauth.sdk.tokens.Credentials
import io.phasetwo.keycloak.nativeauth.sdk.web.WebAuthenticationPresenter
import java.net.URI
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The TurboModule over the Android SDK (spec/19 §4–§5). Each JavaScript `KeycloakNative` is one SDK
 * instance here, with the `android` module's platform pieces: `KeystoreSecureStore`,
 * `KeystoreDPoPKeys`, the Credential Manager passkey and saved-password platforms (anchored on the
 * React activity on screen) and the Auth Tab browser fallback registered by [KeycloakNativeActivity].
 * Each flow stays here, with its PKCE verifier and pending challenges; JavaScript holds its id.
 *
 * Suspend functions run on [scope] and settle the promise; the scope is cancelled with the React
 * instance. The SDK switches to the main thread itself where a platform API needs it.
 */
class KeycloakNativeModule(private val reactContext: ReactApplicationContext) : NativeKeycloakNativeSpec(reactContext) {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
  private val instances = ConcurrentHashMap<String, KeycloakNative>()
  private val flows = ConcurrentHashMap<String, FlowHandle>()

  /**
   * Credentials of released flows that were not stored yet, so `credentialsManager.store` works after
   * `flow.release()`; the last few only.
   */
  private val releasedCredentials = object : LinkedHashMap<String, Pair<KeycloakNative, Credentials>>() {
    override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pair<KeycloakNative, Credentials>>?) = size > 4
  }

  /** A flow and what it ended with, for the browser fallback and `storeCredentials`. */
  private class FlowHandle(val kc: KeycloakNative, val flow: NativeLoginFlow) {
    @Volatile var redirect: RedirectToWebRequest? = null

    @Volatile var credentials: Credentials? = null

    /** The running `respondWithCaptcha`, stopped by `cancelCaptcha`, `cancel` and `releaseFlow`. */
    @Volatile var captchaJob: Job? = null

    fun stopCaptcha() {
      captchaJob?.cancel()
      captchaJob = null
    }
  }

  override fun configure(instanceId: String, config: String, promise: Promise) = settle(promise) {
    val c = BridgeJson.config(config)
    val context = reactContext.applicationContext
    val currentActivity = { reactContext.currentActivity }
    val options = KeycloakNative.Options(
      dpop = c.dpop,
      hardwareKeys = KeystoreDPoPKeys(context),
      allowRpIdMismatch = c.allowRpIdMismatch,
      secureStore = KeystoreSecureStore(context, namespace = c.storageNamespace ?: c.clientId),
      passkeyPlatform = CredentialManagerPasskeyPlatform(context, currentActivity),
      savedPasswordPlatform = CredentialManagerSavedPasswordPlatform(context, currentActivity),
      webPresenter = WebAuthenticationPresenter { url, redirectUri ->
        KeycloakNativeActivity.presenter(c.ephemeralWebSession).authenticate(url, redirectUri)
      },
      metadataCacheTtl = (c.metadataCacheTtlSeconds ?: 300L).seconds,
    )
    instances[instanceId] = KeycloakNative.configure(URI(c.issuer), c.clientId, options)
    null
  }

  override fun createFlow(instanceId: String, parameters: String, stepUp: Boolean, promise: Promise) = settle(promise) {
    val kc = instance(instanceId)
    val loginParameters = BridgeJson.loginParameters(parameters)
    val flow = if (stepUp) kc.authentication().stepUp(loginParameters) else kc.authentication().startLogin(loginParameters)
    val id = UUID.randomUUID().toString()
    flows[id] = FlowHandle(kc, flow)
    id
  }

  override fun start(flowId: String, promise: Promise) = settle(promise) {
    val handle = flow(flowId)
    handle.encode(handle.flow.start())
  }

  override fun respond(flowId: String, challengeId: String, challengeType: String, answer: String, additionalFields: String, promise: Promise) =
    settle(promise) {
      val handle = flow(flowId)
      val type = ChallengeType.fromWire(challengeType)
      val challenge = handle.flow.pendingChallenges.firstOrNull { it.id == challengeId && it.type == type }
        ?: throw NativeAuthError(NativeAuthError.Code.FLOW_STATE, errorDescription = "Challenge $challengeType is not in the pending set")
      val step = handle.flow.respond(BridgeJson.answer(answer, type), challenge, BridgeJson.stringMap(BridgeJson.parseObject(additionalFields)))
      handle.encode(step)
    }

  override fun respondWithPasskey(flowId: String, challengeId: String, preferImmediatelyAvailableCredentials: Boolean, promise: Promise) =
    settle(promise) {
      val handle = flow(flowId)
      val challenge = handle.pending(challengeId, ChallengeType.Passkey)
      val params = challenge.passkeyParams
        ?: throw NativeAuthError(NativeAuthError.Code.INVALID_RESPONSE, errorDescription = "passkey challenge without usable params")
      val assertion = handle.kc.passkeys().assert(params, preferImmediatelyAvailableCredentials)
      handle.encode(handle.flow.respond(ChallengeAnswer.Passkey(assertion), challenge))
    }

  override fun respondWithPasskeyRegistration(flowId: String, challengeId: String, label: String, promise: Promise) = settle(promise) {
    val handle = flow(flowId)
    val challenge = handle.pending(challengeId, ChallengeType.PasskeyRegistration)
    val params = challenge.passkeyRegistrationParams
      ?: throw NativeAuthError(NativeAuthError.Code.INVALID_RESPONSE, errorDescription = "passkey_registration challenge without usable params")
    val attestation = handle.kc.passkeys().register(params)
    handle.encode(handle.flow.respond(ChallengeAnswer.PasskeyRegistration(attestation, label.ifEmpty { null }), challenge))
  }

  override fun respondWithPushEnrollment(
    flowId: String,
    challengeId: String,
    deviceLabel: String,
    pushProviderType: String,
    pushProviderId: String,
    promise: Promise,
  ) = settle(promise) {
    val handle = flow(flowId)
    val challenge = handle.pending(challengeId, ChallengeType.PushEnrollment)
    val params = challenge.pushEnrollmentParams
      ?: throw NativeAuthError(NativeAuthError.Code.INVALID_RESPONSE, errorDescription = "push_enrollment challenge without params")
    val push = handle.kc.push()
    val prepared = push.prepareEnrollment(params, deviceLabel, pushProviderType, pushProviderId.ifEmpty { null })
    val step = handle.flow.respond(prepared.answer, challenge)
    // Stored once the server moved on from the challenge (an error on it means it was refused).
    if (step.challenges.orEmpty().none { it.type == ChallengeType.PushEnrollment && it.error != null }) push.commit(prepared)
    handle.encode(step)
  }

  /**
   * Solves the pending `captcha` puzzle with the SDK's `LoginFlow.solveCaptcha` (`Altcha.solve` on
   * `Dispatchers.Default`, spec/03 §4.22) and answers it. The job is kept on the flow, so
   * `cancelCaptcha`, `cancel` and `releaseFlow` stop the search; the promise then rejects with
   * `flow_state` and nothing is sent. `captcha_failed`, `slow_down`, `access_denied` and
   * `server_error` reject with their codes.
   */
  override fun respondWithCaptcha(flowId: String, challengeId: String, promise: Promise) {
    val handle = flows[flowId]
    // Undispatched: the body reaches its first suspension point (the solver) before the job can be
    // cancelled, so a cancelled job always settles the promise.
    val job = launchSettled(promise, CoroutineStart.UNDISPATCHED) {
      val h = flow(flowId)
      val challenge = h.pending(challengeId, ChallengeType.Captcha)
      h.encode(h.flow.solveCaptcha(challenge))
    }
    if (handle != null) {
      handle.captchaJob?.cancel()
      handle.captchaJob = job
      job.invokeOnCompletion { if (handle.captchaJob === job) handle.captchaJob = null }
    }
  }

  override fun cancelCaptcha(flowId: String) {
    flows[flowId]?.stopCaptcha()
  }

  override fun cancel(flowId: String, promise: Promise) {
    flows[flowId]?.stopCaptcha()
    settle(promise) {
      flows[flowId]?.flow?.cancel()
      null
    }
  }

  override fun completeWebFallback(flowId: String, promise: Promise) = settle(promise) {
    val handle = flow(flowId)
    val request = handle.redirect
      ?: throw NativeAuthError(NativeAuthError.Code.FLOW_STATE, errorDescription = "This flow did not end in redirectToWeb")
    val credentials = handle.kc.webFallback().complete(request, handle.flow)
    handle.credentials = credentials
    // spec/21: an application-initiated action that continued in the browser reports its outcome.
    val status = handle.flow.kcActionStatus?.wire
    val json = BridgeJson.credentials(credentials)
    (if (status == null) json else JsonObject(json + ("kcActionStatus" to JsonPrimitive(status)))).toString()
  }

  override fun storeCredentials(flowId: String, promise: Promise) = settle(promise) {
    val (kc, credentials) = flows[flowId]?.let { handle -> handle.credentials?.let { handle.kc to it } }
      ?: synchronized(releasedCredentials) { releasedCredentials.remove(flowId) }
      ?: throw NativeAuthError(NativeAuthError.Code.FLOW_STATE, errorDescription = "This flow has not produced credentials")
    kc.credentialsManager().store(credentials)
    null
  }

  override fun releaseFlow(flowId: String) {
    val handle = flows.remove(flowId) ?: return
    handle.stopCaptcha()
    handle.credentials?.let { synchronized(releasedCredentials) { releasedCredentials[flowId] = handle.kc to it } }
  }

  override fun credentials(instanceId: String, minTtlSeconds: Double, promise: Promise) = settle(promise) {
    BridgeJson.credentials(instance(instanceId).credentialsManager().credentials(minTtlSeconds.seconds)).toString()
  }

  override fun storedCredentials(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).credentialsManager().stored()?.let { BridgeJson.credentials(it).toString() }
  }

  override fun hasValidCredentials(instanceId: String, minTtlSeconds: Double, promise: Promise) = settle(promise) {
    instance(instanceId).credentialsManager().hasValid(minTtlSeconds.seconds)
  }

  override fun resourceRequestHeaders(instanceId: String, method: String, url: String, promise: Promise) = settle(promise) {
    val kc = instance(instanceId)
    BridgeJson.headers(kc.resourceRequestHeaders(kc.credentialsManager().credentials(), method, URI(url)))
  }

  override fun logout(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).credentialsManager().logout()
    null
  }

  override fun clearCredentials(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).credentialsManager().clear()
    null
  }

  override fun metadata(instanceId: String, forceRefresh: Boolean, promise: Promise) = settle(promise) {
    instance(instanceId).metadata(forceRefresh).raw?.toString() ?: "{}"
  }

  override fun dpopKeyThumbprint(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).dpopKeyThumbprint()
  }

  override fun pickSavedPassword(instanceId: String, promise: Promise) = settle(promise) {
    val saved = instance(instanceId).pickSavedPassword()
    BridgeJson.savedPassword(saved.username, saved.password)
  }

  override fun savePassword(instanceId: String, username: String, password: String, promise: Promise) = settle(promise) {
    instance(instanceId).savePassword(username, password)
    null
  }

  override fun registerNewPasskey(instanceId: String, label: String, promise: Promise) = settle(promise) {
    val kc = instance(instanceId)
    val registered = kc.passkeys().registerNewPasskey(label.ifEmpty { null }, kc.credentialsManager().credentials())
    BridgeJson.registeredPasskey(registered.credentialId, registered.label)
  }

  override fun pushEnrollment(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).push().enrollment()?.let(BridgeJson::enrollment)
  }

  override fun pushEnroll(instanceId: String, deviceLabel: String, pushProviderType: String, pushProviderId: String, promise: Promise) =
    settle(promise) {
      BridgeJson.enrollment(instance(instanceId).push().enroll(deviceLabel, pushProviderType, pushProviderId.ifEmpty { null }))
    }

  override fun pushForgetEnrollment(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).push().forgetEnrollment()
    null
  }

  override fun pushPendingApprovals(instanceId: String, promise: Promise) = settle(promise) {
    BridgeJson.approvals(instance(instanceId).push().pendingApprovals())
  }

  override fun pushRespond(instanceId: String, cid: String, action: String, userVerification: String, promise: Promise) = settle(promise) {
    val approval = when (action) {
      "approve" -> PushApprovalAction.Approve(userVerification.ifEmpty { null })
      "deny" -> PushApprovalAction.Deny
      else -> throw NativeAuthError(NativeAuthError.Code.INVALID_PARAMETER, errorDescription = "Unknown push action '$action'")
    }
    instance(instanceId).push().respond(cid, approval)
  }

  override fun pushHandleMessage(instanceId: String, data: String, promise: Promise) = settle(promise) {
    instance(instanceId).push().handleMessage(BridgeJson.stringMap(BridgeJson.parseObject(data)))?.let(BridgeJson::payload)
  }

  override fun pushUpdateProvider(instanceId: String, pushProviderType: String, pushProviderId: String, promise: Promise) = settle(promise) {
    instance(instanceId).push().updatePushProvider(pushProviderType, pushProviderId)
    null
  }

  override fun pushRotateKey(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).push().rotateKey()
    null
  }

  override fun pushLockout(instanceId: String, promise: Promise) = settle(promise) {
    instance(instanceId).push().lockout()
    null
  }

  override fun invalidate() {
    scope.cancel()
    flows.clear()
    super.invalidate()
  }

  // ---

  private fun FlowHandle.encode(step: FlowStep): String {
    when (step) {
      is FlowStep.Authorized -> credentials = step.credentials
      is FlowStep.RedirectToWeb -> redirect = step.request
      is FlowStep.Challenges -> {}
    }
    return BridgeJson.step(step, flow.expiresIn, flow.kcActionStatus)
  }

  /** The pending challenge with this id and type; JavaScript checks too, the native flow is the authority. */
  private fun FlowHandle.pending(challengeId: String, type: ChallengeType) =
    flow.pendingChallenges.firstOrNull { it.id == challengeId && it.type == type }
      ?: throw NativeAuthError(NativeAuthError.Code.FLOW_STATE, errorDescription = "Challenge ${type.wire} is not in the pending set")

  private fun instance(id: String): KeycloakNative =
    instances[id] ?: throw NativeAuthError(NOT_CONFIGURED, errorDescription = "KeycloakNative instance $id is not configured")

  private fun flow(id: String): FlowHandle =
    flows[id] ?: throw NativeAuthError(NativeAuthError.Code.FLOW_STATE, errorDescription = "Unknown or released flow $id")

  /** Runs [body] on [scope] and resolves with its result, or rejects with the SDK's error code. */
  private fun settle(promise: Promise, body: suspend () -> Any?) {
    launchSettled(promise, body = body)
  }

  /** [settle], returning the job so the call can be cancelled (a cancelled job rejects with `flow_state`). */
  private fun launchSettled(promise: Promise, start: CoroutineStart = CoroutineStart.DEFAULT, body: suspend () -> Any?): Job =
    scope.launch(start = start) {
      try {
        promise.resolve(body())
      } catch (e: CancellationException) {
        promise.reject(NativeAuthError.Code.FLOW_STATE, "Cancelled", e)
        throw e
      } catch (e: NativeAuthError) {
        promise.reject(e.code, e.errorDescription ?: e.code, e, userInfo(e))
      } catch (e: Exception) {
        promise.reject(NativeAuthError.Code.INVALID_RESPONSE, e.message ?: e.toString(), e)
      }
    }

  private fun userInfo(e: NativeAuthError) = Arguments.createMap().apply {
    e.statusCode?.let { putInt("statusCode", it) }
    putBoolean("isNetworkError", e.isNetworkError)
    putBoolean("isRetryable", e.isRetryable)
    e.retryAfter?.let { putDouble("retryAfter", it) }
  }

  companion object {
    const val NAME = NativeKeycloakNativeSpec.NAME

    /** `NativeAuthErrorCode.notConfigured` of `src/model.ts`. */
    const val NOT_CONFIGURED = "not_configured"
  }
}
