package io.phasetwo.keycloak.nativeauth.endpoint;

import io.phasetwo.keycloak.nativeauth.core.compat.KeycloakCompat;
import io.phasetwo.keycloak.nativeauth.core.model.Protocol;
import io.phasetwo.keycloak.nativeauth.core.session.AuthSessionClaims;
import io.phasetwo.keycloak.nativeauth.core.session.AuthSessionCodec;
import io.phasetwo.keycloak.nativeauth.core.session.InvalidAuthSessionException;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.jboss.logging.Logger;
import org.keycloak.OAuth2Constants;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocolService;
import org.keycloak.protocol.oidc.utils.RedirectUtils;
import org.keycloak.services.ErrorPage;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;

/**
 * The SSO cookie session (spec/22 §6): a web client whose {@code native-auth.web-sso-cookie} is on
 * trades its post-login {@code auth_session} for a one-time code ({@link #code}, an XHR with the SDK's
 * DPoP proof), then the browser posts the code to {@link #cookie}, which sets Keycloak's {@code
 * KEYCLOAK_IDENTITY} / {@code KEYCLOAK_SESSION} cookies for the <em>same</em> user session. The SDK's
 * default posts it with a credentialed {@code fetch} ({@code response_mode=json}, answered with JSON)
 * and confirms with {@link #status} that the browser kept the cookie; a top-level navigation (page or
 * popup, answered with a {@code 303} to the client's exact web fallback redirect URI) is the fallback
 * when Keycloak and the app are on different sites.
 *
 * <p>Login CSRF: the cookie request must carry an {@code Origin} equal to the redirect URI's origin
 * (a browser sets it on every cross-origin form POST and a page cannot forge it), and the code is
 * bound to a PKCE verifier the SDK keeps. With {@code request_uri} (a pending {@code redirect_to_web}
 * of a signed-in user) the navigation continues to the authorization endpoint once the cookie is set,
 * so Keycloak's page does not ask for the password again (§6.5). Seventh class allowed to use Keycloak-internal APIs
 * (spec/08 R2): {@code AuthenticationManager.createLoginCookie} / {@code isSessionValid} / {@code
 * authenticateIdentityCookie}, {@code
 * RedirectUtils} and {@code ErrorPage}, all with the same signatures on 26.4, 26.6 and 26.8.
 */
final class SsoCookieEndpoint {

  private static final Logger log = Logger.getLogger(SsoCookieEndpoint.class);
  private static final Pattern CODE_CHALLENGE = Pattern.compile("^[A-Za-z0-9_-]{43}$");
  private static final Pattern CODE_VERIFIER = Pattern.compile("^[A-Za-z0-9._~-]{43,128}$");
  static final int MAX_STATE_LENGTH = 512;
  static final String DETAIL_SSO_COOKIE = "native_sso_cookie";
  private static final String STORE_PREFIX = "native-auth-sso-cookie:";
  private static final String K_CLIENT = "client_id";
  private static final String K_USER_SESSION = "user_session_id";
  private static final String K_CHALLENGE = "code_challenge";
  private static final String K_REDIRECT_URI = "redirect_uri";

  private final KeycloakSession session;
  private final RealmModel realm;
  private ClientModel requestClient;

  SsoCookieEndpoint(KeycloakSession session) {
    this.session = session;
    this.realm = session.getContext().getRealm();
  }

  /** The client of the handled request, once known (for CORS on {@link #code}). */
  ClientModel requestClient() {
    return requestClient;
  }

  // ---------------------------------------------------------------------------------------------
  // POST /native-auth/sso-cookie/code (XHR from the SPA)

  Response code(MultivaluedMap<String, String> form) {
    EventBuilder event = event().detail(DETAIL_SSO_COOKIE, "code");
    try {
      String jkt = DPoPProofChecker.thumbprint(session);
      ClientModel client = nativeClient(form.getFirst(Protocol.CLIENT_ID));
      requestClient = client;
      event.client(client);
      if (!NativeAuthConfig.webSsoCookieEnabled(client)) {
        throw new NativeAuthException(
            Response.Status.FORBIDDEN, Protocol.ERR_UNAUTHORIZED_CLIENT, Protocol.CLIENT_ATTR_WEB_SSO_COOKIE + " is not enabled for this client");
      }
      String redirectUri = returnUri(client);
      if (redirectUri == null) {
        throw new NativeAuthException(
            Response.Status.FORBIDDEN,
            Protocol.ERR_UNAUTHORIZED_CLIENT,
            "the client has no exact web fallback redirect URI (" + Protocol.CLIENT_ATTR_WEB_FALLBACK_REDIRECT_URI + ") among its redirect URIs");
      }
      String challenge = form.getFirst(Protocol.CODE_CHALLENGE);
      if (challenge == null || !CODE_CHALLENGE.matcher(challenge).matches() || !OAuth2Constants.PKCE_METHOD_S256.equals(form.getFirst(Protocol.CODE_CHALLENGE_METHOD))) {
        throw new NativeAuthException(
            Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_REQUEST, "code_challenge (S256) and code_challenge_method=S256 are required");
      }
      UserSessionModel userSession = postLoginSession(form.getFirst(Protocol.AUTH_SESSION), client, jkt);
      event.user(userSession.getUser()).session(userSession);

      String code = SecretGenerator.getInstance().generateSecureID();
      int lifespan = Math.max(1, realm.getAccessCodeLifespan());
      Map<String, String> data = new HashMap<>();
      data.put(K_CLIENT, client.getClientId());
      data.put(K_USER_SESSION, userSession.getId());
      data.put(K_CHALLENGE, challenge);
      data.put(K_REDIRECT_URI, redirectUri);
      session.singleUseObjects().put(storeKey(code), lifespan, data);
      log.debugf("Issued an SSO cookie code for user session %s (client %s)", AuthSessionCodec.hashPrefix(userSession.getId()), client.getClientId());

      Map<String, Object> body = new LinkedHashMap<>();
      body.put(Protocol.SSO_CODE, code);
      body.put(Protocol.EXPIRES_IN, lifespan);
      body.put(Protocol.COOKIE_ENDPOINT, cookieEndpoint());
      body.put(Protocol.REDIRECT_URI, redirectUri);
      return Responses.json(Response.Status.OK, body);
    } catch (NativeAuthException e) {
      event.detail(Details.REASON, e.getMessage()).error(eventError(e.error()));
      return e.toResponse();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // POST /native-auth/sso-cookie/logout (XHR from the SPA)

  /**
   * Ends the whole user session behind a post-login {@code auth_session}, every client in it included
   * (Keycloak's backchannel logout), so signing out of the app also signs the browser out once the
   * SSO cookie may have been set. Revoking the app's refresh token alone would only remove the app's
   * client session and leave the browser signed in when another app joined the session.
   */
  Response logout(MultivaluedMap<String, String> form) {
    EventBuilder event = event().event(EventType.LOGOUT).detail(DETAIL_SSO_COOKIE, "logout");
    try {
      String jkt = DPoPProofChecker.thumbprint(session);
      ClientModel client = nativeClient(form.getFirst(Protocol.CLIENT_ID));
      requestClient = client;
      event.client(client);
      if (!NativeAuthConfig.webSsoCookieEnabled(client)) {
        throw new NativeAuthException(
            Response.Status.FORBIDDEN, Protocol.ERR_UNAUTHORIZED_CLIENT, Protocol.CLIENT_ATTR_WEB_SSO_COOKIE + " is not enabled for this client");
      }
      UserSessionModel userSession = postLoginSession(form.getFirst(Protocol.AUTH_SESSION), client, jkt);
      event.user(userSession.getUser()).session(userSession);
      AuthenticationManager.backchannelLogout(
          session, realm, userSession, session.getContext().getUri(), session.getContext().getConnection(), session.getContext().getRequestHeaders(), true);
      event.success();
      return Response.noContent().header("Cache-Control", "no-store").header("Pragma", "no-cache").build();
    } catch (NativeAuthException e) {
      event.detail(Details.REASON, e.getMessage()).error(eventError(e.error()));
      return e.toResponse();
    }
  }

  /** The post-login {@code auth_session}'s user session, refusing anything the step-up would refuse. */
  private UserSessionModel postLoginSession(String token, ClientModel client, String jkt) {
    if (token == null || token.isBlank()) {
      throw new NativeAuthException(Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_REQUEST, "auth_session is required");
    }
    String ref = AuthSessionCodec.hashPrefix(token);
    AuthSessionClaims claims;
    try {
      claims = new AuthSessionCodec(new RealmAuthSessionKeys(session, realm)).decode(token);
    } catch (InvalidAuthSessionException e) {
      log.debugf("SSO cookie code refused for auth_session %s: %s", ref, e.getMessage());
      throw invalidSession("auth_session is invalid");
    }
    if (!claims.isPostLogin()) {
      throw invalidSession("auth_session is not a post-login value; finish the login first");
    }
    if (!client.getClientId().equals(claims.getClientId())) {
      throw invalidSession("client_id does not match auth_session");
    }
    if (claims.getJkt() == null && !NativeAuthConfig.webSsoCookieAllowsWithoutDpop(client)) {
      // spec/22 §6: DPoP is required by default, so a stolen auth_session alone never mints a code.
      throw new NativeAuthException(
          Response.Status.BAD_REQUEST,
          Protocol.ERR_INVALID_DPOP_PROOF,
          "the SSO cookie needs a DPoP-bound session; sign in with DPoP or set " + Protocol.CLIENT_ATTR_WEB_SSO_COOKIE_ALLOW_WITHOUT_DPOP);
    }
    if (claims.getJkt() != null && !claims.getJkt().equals(jkt)) {
      // spec/03 §8: a session bound to a DPoP key needs a proof with that key here too.
      throw invalidSession("auth_session is bound to a different DPoP key");
    }
    UserSessionModel userSession = session.sessions().getUserSession(realm, claims.getUserSessionId());
    if (userSession == null || userSession.getUser() == null || !AuthenticationManager.isSessionValid(realm, userSession)) {
      throw invalidSession("the user session behind auth_session has ended; start a new login");
    }
    if (!userSession.getUser().isEnabled()) {
      throw invalidSession("the user is disabled; start a new login");
    }
    return userSession;
  }

  // ---------------------------------------------------------------------------------------------
  // POST /native-auth/sso-cookie (top-level form navigation from the SPA's origin)

  Response cookie(MultivaluedMap<String, String> form) {
    // spec/22 §6.3: response_mode=json is the credentialed fetch form (the SDK's default), answered
    // with JSON; without it the request is a top-level navigation, answered with a 303.
    boolean json = Protocol.RESPONSE_MODE_JSON.equals(form.getFirst(Protocol.RESPONSE_MODE));
    EventBuilder event = event().event(EventType.CODE_TO_TOKEN).detail(DETAIL_SSO_COOKIE, json ? "cookie_fetch" : "cookie");
    String clientId = form.getFirst(Protocol.CLIENT_ID);
    ClientModel client = clientId == null ? null : realm.getClientByClientId(clientId);
    if (client == null || !client.isEnabled() || !NativeAuthConfig.isNativeEnabled(client)) {
      event.error(Errors.CLIENT_NOT_FOUND);
      return json
          ? jsonError(null, Response.Status.UNAUTHORIZED, Protocol.ERR_INVALID_CLIENT, "Client not found or not enabled for native authentication")
          : errorPage(Messages.CLIENT_NOT_FOUND);
    }
    event.client(client);
    // Nothing is sent back to a URI that is not the client's own exact one.
    String redirectUri = form.getFirst(Protocol.REDIRECT_URI);
    String expected = returnUri(client);
    // The fetch form's answers are readable only by the app's exact origin (credentialed CORS).
    String corsOrigin = json ? appOrigin(expected) : null;
    if (redirectUri == null || expected == null || !expected.equals(redirectUri)) {
      event.detail(Details.REDIRECT_URI, redirectUri).error(Errors.INVALID_REDIRECT_URI);
      return json
          ? jsonError(corsOrigin, Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_REQUEST, "redirect_uri is not the client's web fallback redirect URI")
          : errorPage(Messages.INVALID_REDIRECT_URI);
    }
    event.detail(Details.REDIRECT_URI, redirectUri);
    String state = form.getFirst(Protocol.STATE);
    if (state != null && state.length() > MAX_STATE_LENGTH) {
      event.error(Errors.INVALID_REQUEST);
      return json ? jsonError(corsOrigin, Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_REQUEST, "state is too long") : errorPage(Messages.INVALID_REQUEST);
    }
    // spec/22 §6.5: the browser fallback of a signed-in user posts here first and continues to the
    // authorization endpoint with the pushed request, whatever happens to the cookie.
    String requestUri = form.getFirst(Protocol.REQUEST_URI);
    if (json && requestUri != null) {
      event.error(Errors.INVALID_REQUEST);
      return jsonError(corsOrigin, Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_REQUEST, "request_uri needs the navigation form (no response_mode)");
    }
    if (requestUri != null && (!requestUri.startsWith(KeycloakCompat.PAR_REQUEST_URI_PREFIX) || requestUri.length() > MAX_STATE_LENGTH)) {
      event.error(Errors.INVALID_REQUEST);
      return errorPage(Messages.INVALID_REQUEST);
    }
    Outcome outcome = setCookie(form, client, redirectUri, event);
    if (json) {
      if (outcome.error() != null) return jsonError(corsOrigin, statusOf(outcome.error()), outcome.error(), outcome.description());
      return WebCors.credentialed(Responses.json(Response.Status.OK, Map.of(Protocol.SSO_COOKIE, Protocol.SSO_COOKIE_SET)), corsOrigin);
    }
    if (requestUri != null) {
      String authorize =
          OIDCLoginProtocolService.authUrl(UriBuilder.fromUri(session.getContext().getUri().getBaseUri())).build(realm.getName()).toString()
              + "?" + OAuth2Constants.CLIENT_ID + "=" + URLEncoder.encode(client.getClientId(), StandardCharsets.UTF_8)
              + "&" + Protocol.REQUEST_URI + "=" + URLEncoder.encode(requestUri, StandardCharsets.UTF_8);
      return Response.seeOther(URI.create(authorize)).header("Cache-Control", "no-store").header("Pragma", "no-cache").build();
    }
    if (outcome.error() != null) return back(redirectUri, state, outcome.error(), outcome.description());
    return redirect(redirectUri, state, Map.of(Protocol.SSO_COOKIE, Protocol.SSO_COOKIE_SET));
  }

  // ---------------------------------------------------------------------------------------------
  // POST /native-auth/sso-cookie/status (credentialed fetch from the SPA's origin)

  /**
   * Whether the browser kept Keycloak's identity cookie for the app's own user session (spec/22
   * §6.4): the SDK asks right after the fetch form, because a browser that blocks third-party cookies
   * drops the {@code Set-Cookie} of a cross-site response without telling the page.
   *
   * <p>Not a login oracle: only the exact origin of a client with the setting on gets an answer (any
   * other origin, or none, is refused before the cookie is read, and gets no CORS headers), the
   * answer is a boolean for a {@code sid} the caller must already hold, and it never names the user
   * or the session the cookie belongs to.
   */
  Response status(MultivaluedMap<String, String> form) {
    String clientId = form.getFirst(Protocol.CLIENT_ID);
    ClientModel client = clientId == null ? null : realm.getClientByClientId(clientId);
    if (client == null || !client.isEnabled() || !NativeAuthConfig.isNativeEnabled(client)) {
      return Responses.error(Response.Status.UNAUTHORIZED, Protocol.ERR_INVALID_CLIENT, "Client not found or not enabled for native authentication");
    }
    String expected = NativeAuthConfig.webSsoCookieEnabled(client) ? returnUri(client) : null;
    if (expected == null) {
      return Responses.error(Response.Status.FORBIDDEN, Protocol.ERR_UNAUTHORIZED_CLIENT, Protocol.CLIENT_ATTR_WEB_SSO_COOKIE + " is not enabled for this client");
    }
    String corsOrigin = appOrigin(expected);
    if (corsOrigin == null) {
      // Refused before the cookie is read: another origin learns nothing, not even by timing.
      return vary(Responses.error(Response.Status.FORBIDDEN, Protocol.ERR_ACCESS_DENIED, "the request did not come from the application's origin"));
    }
    String sid = form.getFirst(Protocol.SID);
    if (sid == null || sid.isBlank() || sid.length() > MAX_STATE_LENGTH) {
      return jsonError(corsOrigin, Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_REQUEST, "sid is required");
    }
    AuthenticationManager.AuthResult cookie = AuthenticationManager.authenticateIdentityCookie(session, realm, true);
    boolean active =
        cookie != null
            && cookie.getSession() != null
            && cookie.getUser() != null
            && cookie.getUser().isEnabled()
            && MessageDigest.isEqual(sid.getBytes(StandardCharsets.UTF_8), cookie.getSession().getId().getBytes(StandardCharsets.UTF_8));
    return WebCors.credentialed(Responses.json(Response.Status.OK, Map.of(Protocol.ACTIVE, active)), corsOrigin);
  }

  /** {@code error} is {@code null} once the cookie is set. */
  private record Outcome(String error, String description) {}

  private Outcome setCookie(MultivaluedMap<String, String> form, ClientModel client, String redirectUri, EventBuilder event) {
    if (!NativeAuthConfig.webSsoCookieEnabled(client)) {
      event.error(Errors.NOT_ALLOWED);
      return new Outcome(Protocol.ERR_UNAUTHORIZED_CLIENT, Protocol.CLIENT_ATTR_WEB_SSO_COOKIE + " is not enabled for this client");
    }
    // Login CSRF (spec/22 §6.3): only a page on the app's own origin can make the browser send this Origin.
    String origin = WebCors.origin(session);
    if (origin == null || !origin.toLowerCase(Locale.ROOT).equals(origin(redirectUri))) {
      log.debugf("SSO cookie request for client %s refused: Origin %s is not the redirect URI's origin", client.getClientId(), origin);
      event.detail("origin", origin).error(Errors.ILLEGAL_ORIGIN);
      return new Outcome(Protocol.ERR_ACCESS_DENIED, "the request did not come from the application's origin");
    }
    String code = form.getFirst(Protocol.SSO_CODE);
    Map<String, String> data = code == null || code.isBlank() ? null : session.singleUseObjects().remove(storeKey(code));
    if (data == null) {
      event.error(Errors.INVALID_CODE);
      return new Outcome(Protocol.ERR_INVALID_GRANT, "sso_code is unknown, expired or already used");
    }
    event.detail(Details.CODE_ID, AuthSessionCodec.hashPrefix(code));
    if (!client.getClientId().equals(data.get(K_CLIENT)) || !redirectUri.equals(data.get(K_REDIRECT_URI))) {
      event.error(Errors.INVALID_CODE);
      return new Outcome(Protocol.ERR_INVALID_GRANT, "sso_code was issued for another client");
    }
    String verifier = form.getFirst(Protocol.CODE_VERIFIER);
    if (verifier == null || !CODE_VERIFIER.matcher(verifier).matches() || !MessageDigest.isEqual(s256(verifier), data.get(K_CHALLENGE).getBytes(StandardCharsets.US_ASCII))) {
      event.error(Errors.PKCE_VERIFICATION_FAILED);
      return new Outcome(Protocol.ERR_INVALID_GRANT, "code_verifier does not match");
    }
    UserSessionModel userSession = session.sessions().getUserSession(realm, data.get(K_USER_SESSION));
    if (userSession == null || userSession.getUser() == null || !AuthenticationManager.isSessionValid(realm, userSession)) {
      event.error(Errors.SESSION_EXPIRED);
      return new Outcome(Protocol.ERR_INVALID_GRANT, "the user session has ended");
    }
    UserModel user = userSession.getUser();
    event.user(user).session(userSession);
    if (!user.isEnabled()) {
      event.error(Errors.USER_DISABLED);
      return new Outcome(Protocol.ERR_INVALID_GRANT, "the user is disabled");
    }
    // The same user session the SDK's tokens belong to: no new session, no new client session.
    AuthenticationManager.createLoginCookie(session, realm, user, userSession, session.getContext().getUri(), session.getContext().getConnection());
    event.success();
    log.debugf("Set the SSO cookie for user session %s (client %s)", AuthSessionCodec.hashPrefix(userSession.getId()), client.getClientId());
    return new Outcome(null, null);
  }

  // ---------------------------------------------------------------------------------------------
  // Helpers

  /** The client's exact web fallback redirect URI when it is also a registered redirect URI, else {@code null}. */
  private String returnUri(ClientModel client) {
    String uri = NativeAuthConfig.webFallbackRedirectUri(client);
    if (uri == null || uri.contains("*")) return null;
    String verified = RedirectUtils.verifyRedirectUri(session, uri, client);
    return uri.equals(verified) ? uri : null;
  }

  /**
   * Whether {@code origin} is exactly the app origin (the web fallback redirect URI's origin) of an
   * enabled native client with the SSO cookie setting on: the only origins a credentialed preflight
   * allows.
   */
  static boolean isAppOrigin(KeycloakSession session, String origin) {
    String wanted = origin.toLowerCase(Locale.ROOT);
    SsoCookieEndpoint endpoint = new SsoCookieEndpoint(session);
    return endpoint.realm
        .getClientsStream()
        .filter(ClientModel::isEnabled)
        .filter(NativeAuthConfig::isNativeEnabled)
        .filter(NativeAuthConfig::webSsoCookieEnabled)
        .map(endpoint::returnUri)
        .anyMatch(uri -> uri != null && origin(uri).equals(wanted));
  }

  private ClientModel nativeClient(String clientId) {
    if (clientId == null || clientId.isBlank()) {
      throw new NativeAuthException(Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_REQUEST, "client_id is required");
    }
    ClientModel client = realm.getClientByClientId(clientId);
    if (client == null || !client.isEnabled() || !NativeAuthConfig.isNativeEnabled(client)) {
      throw new NativeAuthException(
          Response.Status.UNAUTHORIZED, Protocol.ERR_INVALID_CLIENT, "Client not found or not enabled for native authentication");
    }
    return client;
  }

  private String cookieEndpoint() {
    return UriBuilder.fromUri(session.getContext().getUri().getBaseUri())
        .path("realms/{realm}/" + Protocol.RESOURCE_ID + "/sso-cookie")
        .build(realm.getName())
        .toString();
  }

  private String storeKey(String code) {
    return STORE_PREFIX + realm.getId() + ":" + code;
  }

  private EventBuilder event() {
    return new EventBuilder(realm, session, session.getContext().getConnection()).event(EventType.CODE_TO_TOKEN);
  }

  /** The request's {@code Origin} when it is exactly the origin of {@code returnUri}, else {@code null}. */
  private String appOrigin(String returnUri) {
    if (returnUri == null) return null;
    String origin = WebCors.origin(session);
    String expected = origin(returnUri);
    return origin != null && origin.toLowerCase(Locale.ROOT).equals(expected) ? expected : null;
  }

  /** A JSON error of the fetch form or the status check, readable by {@code corsOrigin} when it is set. */
  private static Response jsonError(String corsOrigin, Response.Status status, String error, String description) {
    Response response = Responses.error(status, error, description);
    return corsOrigin == null ? vary(response) : WebCors.credentialed(response, corsOrigin);
  }

  private static Response vary(Response response) {
    return Response.fromResponse(response).header("Vary", "Origin").build();
  }

  private static Response.Status statusOf(String error) {
    return switch (error) {
      case Protocol.ERR_UNAUTHORIZED_CLIENT, Protocol.ERR_ACCESS_DENIED -> Response.Status.FORBIDDEN;
      default -> Response.Status.BAD_REQUEST;
    };
  }

  private Response errorPage(String message) {
    return ErrorPage.error(session, null, Response.Status.BAD_REQUEST, message);
  }

  private static Response back(String redirectUri, String state, String error, String description) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put("error", error);
    params.put("error_description", description);
    return redirect(redirectUri, state, params);
  }

  private static Response redirect(String redirectUri, String state, Map<String, String> params) {
    Map<String, String> all = new LinkedHashMap<>(params);
    if (state != null && !state.isEmpty()) all.put(Protocol.STATE, state);
    StringBuilder query = new StringBuilder();
    all.forEach((k, v) -> query.append(query.length() == 0 ? "" : "&").append(k).append('=').append(URLEncoder.encode(v, StandardCharsets.UTF_8)));
    int hash = redirectUri.indexOf('#');
    String base = hash < 0 ? redirectUri : redirectUri.substring(0, hash);
    String fragment = hash < 0 ? "" : redirectUri.substring(hash);
    String location = base + (base.contains("?") ? "&" : "?") + query + fragment;
    // 303: the browser follows a POST with a GET of the app's page.
    return Response.seeOther(URI.create(location)).header("Cache-Control", "no-store").header("Pragma", "no-cache").build();
  }

  /** RFC 6454 serialization of the URI's origin, lower case, default port omitted (what a browser sends). */
  static String origin(String uri) {
    URI u = URI.create(uri);
    String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
    String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT);
    int port = u.getPort();
    boolean defaultPort = port == -1 || ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
    return scheme + "://" + host + (defaultPort ? "" : ":" + port);
  }

  private static byte[] s256(String verifier) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(digest).getBytes(StandardCharsets.US_ASCII);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String eventError(String protocolError) {
    return switch (protocolError) {
      case Protocol.ERR_INVALID_SESSION -> Errors.SESSION_EXPIRED;
      case Protocol.ERR_INVALID_CLIENT -> Errors.CLIENT_NOT_FOUND;
      case Protocol.ERR_UNAUTHORIZED_CLIENT -> Errors.NOT_ALLOWED;
      case Protocol.ERR_INVALID_DPOP_PROOF -> Errors.INVALID_DPOP_PROOF;
      default -> Errors.INVALID_REQUEST;
    };
  }

  private static NativeAuthException invalidSession(String description) {
    return new NativeAuthException(Response.Status.BAD_REQUEST, Protocol.ERR_INVALID_SESSION, description);
  }
}
