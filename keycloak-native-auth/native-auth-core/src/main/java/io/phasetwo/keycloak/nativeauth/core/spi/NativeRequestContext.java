package io.phasetwo.keycloak.nativeauth.core.spi;

import io.phasetwo.keycloak.nativeauth.core.json.NativeAuthJson;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeDescriptor;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import io.phasetwo.keycloak.nativeauth.core.model.Protocol;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Glue between the endpoint and the authenticators: notes that mark an authentication session as
 * native, the per-request {@link ChallengeEnvelope}, and the marker {@link Response} authenticators
 * hand to {@code context.challenge()} so the processor stops the flow and returns to the endpoint.
 */
public final class NativeRequestContext {

  private NativeRequestContext() {}

  /** Client note set by the endpoint when it creates the authentication session. */
  public static final String CLIENT_NOTE_NATIVE = "native-auth";

  /** Auth note with the profile version the client negotiated. */
  public static final String AUTH_NOTE_PROTOCOL_VERSION = "native-auth.protocol_version";

  /**
   * Auth note: JSON object {@code {challengeId: challengeType}} of the challenges last issued. Ids are
   * execution ids while the flow runs and the required action's provider id once the flow has
   * finished and a native required action is being served (spec/11 D1).
   */
  public static final String AUTH_NOTE_PENDING = "native-auth.pending";

  /** Auth note: provider id of the native required action whose challenge is currently pending. */
  public static final String AUTH_NOTE_REQUIRED_ACTION = "native-auth.required-action";

  /**
   * Auth note: alias of the user's pending required action the native one serves (spec/03 §4.11);
   * equals the provider id unless the native action substitutes for a Keycloak action.
   */
  public static final String AUTH_NOTE_REQUIRED_ACTION_ALIAS = "native-auth.required-action.alias";

  /**
   * Auth note: the pending native required action marked its descriptor {@code skippable}
   * (spec/03 §4.11); {@code action=skip} is accepted only while it is set.
   */
  public static final String AUTH_NOTE_REQUIRED_ACTION_SKIPPABLE = "native-auth.required-action.skippable";

  /**
   * Client-note prefix for initial-request extension parameters (spec/03 §2.3); the same convention
   * Keycloak's authorization endpoint uses for additional request parameters.
   */
  public static final String CLIENT_NOTE_REQUEST_PARAM_PREFIX = "client_request_param_";

  /**
   * The value of the extension parameter {@code name} (it must start with {@code x_}) the client sent
   * on the initial request of this login or step-up, or {@code null}. Values sent on a continuation
   * request are ordinary form parameters of that request instead.
   */
  public static String extensionParameter(AuthenticationSessionModel authSession, String name) {
    if (name == null || !name.startsWith(Protocol.EXTENSION_PARAM_PREFIX)) {
      throw new IllegalArgumentException("extension parameters start with " + Protocol.EXTENSION_PARAM_PREFIX + ": " + name);
    }
    return authSession.getClientNote(CLIENT_NOTE_REQUEST_PARAM_PREFIX + name);
  }

  /**
   * Auth note set by {@code native-passkey} when it schedules {@code native-passkey-register} for this
   * login with {@code enrol-optional} on: the registration may be declined (spec/03 §4.4, §4.11).
   */
  public static final String AUTH_NOTE_PASSKEY_REGISTER_OPTIONAL = "native-auth.passkey-register.optional";

  public static boolean isPendingRequiredActionSkippable(AuthenticationSessionModel authSession) {
    return "true".equals(authSession.getAuthNote(AUTH_NOTE_REQUIRED_ACTION_SKIPPABLE));
  }

  /** Client note copied from the request's optional {@code device_id} / {@code device_name}. */
  public static final String CLIENT_NOTE_DEVICE_ID = "native-auth.device_id";

  public static final String CLIENT_NOTE_DEVICE_NAME = "native-auth.device_name";

  /**
   * Auth note: the username step did not identify a user (unknown, disabled or locked account) and the
   * session continues with a phantom {@code password} challenge that always fails (spec/03 §4.1).
   * The value is the attempted username; {@link #AUTH_NOTE_PHANTOM_ATTEMPTS} counts the answers.
   */
  public static final String AUTH_NOTE_PHANTOM = "native-auth.phantom";

  public static final String AUTH_NOTE_PHANTOM_ATTEMPTS = "native-auth.phantom.attempts";

  public static boolean isPhantom(AuthenticationSessionModel authSession) {
    return authSession.getAuthNote(AUTH_NOTE_PHANTOM) != null;
  }

  /** Client note: this authentication session is a step-up inside an existing user session (spec/03 §5). */
  public static final String CLIENT_NOTE_STEP_UP = "native-auth.step-up";

  /** Client note: id of the user session a step-up continues. */
  public static final String CLIENT_NOTE_STEP_UP_USER_SESSION = "native-auth.step-up.user-session";

  /** {@link KeycloakSession} attribute holding the envelope for the current request. */
  public static final String SESSION_ATTR_ENVELOPE = "native-auth.envelope";

  /**
   * Request attribute: the {@code error_description} of a flow an authenticator ended with {@code
   * context.failure(ACCESS_DENIED)}, for a reason the client can show (no organization, spec/03 §4.20).
   */
  public static final String SESSION_ATTR_FAILURE_DESCRIPTION = "native-auth.failure-description";

  /**
   * Request attribute: with {@code context.failure(ACCESS_DENIED)}, the number of seconds (an {@link
   * Integer}) the client must wait; the endpoint then answers {@code 429 slow_down} with {@code
   * Retry-After} instead of {@code 403 access_denied} (spec/03 §3.5, the captcha issuance limit of §4.22).
   */
  public static final String SESSION_ATTR_FAILURE_RETRY_AFTER = "native-auth.failure-retry-after";

  /** Entity of the marker response. Never reaches a client; the endpoint replaces it. */
  public static final String MARKER = "native-auth-challenge";

  public static boolean isNative(AuthenticationSessionModel authSession) {
    return authSession != null && "true".equals(authSession.getClientNote(CLIENT_NOTE_NATIVE));
  }

  public static boolean isNative(AuthenticationFlowContext context) {
    return isNative(context.getAuthenticationSession());
  }

  public static void markNative(AuthenticationSessionModel authSession, String protocolVersion) {
    authSession.setClientNote(CLIENT_NOTE_NATIVE, "true");
    authSession.setAuthNote(AUTH_NOTE_PROTOCOL_VERSION, protocolVersion);
  }

  public static ChallengeEnvelope envelope(KeycloakSession session) {
    ChallengeEnvelope envelope = session.getAttribute(SESSION_ATTR_ENVELOPE, ChallengeEnvelope.class);
    if (envelope == null) {
      envelope = new ChallengeEnvelope();
      session.setAttribute(SESSION_ATTR_ENVELOPE, envelope);
    }
    return envelope;
  }

  public static ChallengeEnvelope envelopeIfPresent(KeycloakSession session) {
    return session.getAttribute(SESSION_ATTR_ENVELOPE, ChallengeEnvelope.class);
  }

  public static Response markerResponse() {
    return Response.status(Response.Status.FORBIDDEN).type(MediaType.TEXT_PLAIN_TYPE).entity(MARKER).build();
  }

  public static boolean isMarker(Response response) {
    return response != null && MARKER.equals(response.getEntity());
  }

  /** Records which executions the client may answer next (validated by the endpoint). */
  public static void setPending(AuthenticationSessionModel authSession, List<ChallengeDescriptor> descriptors) {
    Map<String, String> pending = new LinkedHashMap<>();
    for (ChallengeDescriptor d : descriptors) {
      pending.put(d.getId(), d.getType().wire());
    }
    authSession.setAuthNote(AUTH_NOTE_PENDING, NativeAuthJson.write(pending));
  }

  /**
   * Records that the next continuation must go to the native required action {@code providerId}
   * (its {@code challenge_id} is the provider id). Clears any flow-level pending ids.
   */
  public static void setPendingRequiredAction(
      AuthenticationSessionModel authSession, String providerId, ChallengeDescriptor descriptor) {
    descriptor.setId(providerId);
    setPending(authSession, List.of(descriptor));
    authSession.setAuthNote(AUTH_NOTE_REQUIRED_ACTION, providerId);
  }

  /** @return the provider id of the pending native required action, or {@code null} while the flow runs. */
  public static String pendingRequiredAction(AuthenticationSessionModel authSession) {
    return authSession.getAuthNote(AUTH_NOTE_REQUIRED_ACTION);
  }

  /** Records which of the user's required actions (by alias) the pending native action serves. */
  public static void setPendingRequiredActionAlias(AuthenticationSessionModel authSession, String alias) {
    authSession.setAuthNote(AUTH_NOTE_REQUIRED_ACTION_ALIAS, alias);
  }

  /** @return the served alias, falling back to the provider id. */
  public static String pendingRequiredActionAlias(AuthenticationSessionModel authSession) {
    String alias = authSession.getAuthNote(AUTH_NOTE_REQUIRED_ACTION_ALIAS);
    return alias == null ? pendingRequiredAction(authSession) : alias;
  }

  public static void clearPendingRequiredAction(AuthenticationSessionModel authSession) {
    authSession.removeAuthNote(AUTH_NOTE_REQUIRED_ACTION);
    authSession.removeAuthNote(AUTH_NOTE_REQUIRED_ACTION_ALIAS);
    authSession.removeAuthNote(AUTH_NOTE_REQUIRED_ACTION_SKIPPABLE);
    authSession.removeAuthNote(AUTH_NOTE_PENDING);
  }

  /** @return {@code {challengeId: challengeTypeWire}} of the last issued challenge set (possibly empty). */
  @SuppressWarnings("unchecked")
  public static Map<String, String> pending(AuthenticationSessionModel authSession) {
    String note = authSession.getAuthNote(AUTH_NOTE_PENDING);
    if (note == null || note.isBlank()) return Collections.emptyMap();
    try {
      return NativeAuthJson.read(note, Map.class);
    } catch (IOException e) {
      return Collections.emptyMap();
    }
  }

  public static ChallengeType pendingType(AuthenticationSessionModel authSession, String executionId) {
    return ChallengeType.fromWire(pending(authSession).get(executionId));
  }
}
