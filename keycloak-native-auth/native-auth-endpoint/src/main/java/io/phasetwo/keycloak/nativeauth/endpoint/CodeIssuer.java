package io.phasetwo.keycloak.nativeauth.endpoint;

import java.util.Optional;
import org.jboss.logging.Logger;
import org.keycloak.OAuth2Constants;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authentication.authenticators.util.AcrStore;
import org.keycloak.common.ClientConnection;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.Constants;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.utils.OAuth2Code;
import org.keycloak.protocol.oidc.utils.OAuth2CodeParser;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Turns a successfully authenticated native authentication session into a user session plus an
 * authorization code (spec/04 §2.2). This is the second of the two classes allowed to touch
 * Keycloak-internal APIs (spec/08 R2); it reproduces what {@code AuthenticationManager
 * .finishedRequiredActions} → {@code redirectAfterSuccessfulFlow} → {@code
 * OIDCLoginProtocol.authenticated} do for a browser, minus cookies and the redirect.
 */
final class CodeIssuer {

  private static final Logger log = Logger.getLogger(CodeIssuer.class);

  /**
   * Outcome of {@link #complete}: either a code (plus the id of the user session it belongs to, for
   * the post-login {@code auth_session}) or the alias of the next pending required action.
   */
  record Outcome(String code, String userSessionId, String pendingRequiredAction, String kcActionStatus) {}

  private final KeycloakSession session;
  private final RealmModel realm;
  private final ClientConnection connection;
  private final HttpRequest request;
  private final EventBuilder event;

  CodeIssuer(
      KeycloakSession session,
      RealmModel realm,
      ClientConnection connection,
      HttpRequest request,
      EventBuilder event) {
    this.session = session;
    this.realm = realm;
    this.connection = connection;
    this.request = request;
    this.event = event;
  }

  /**
   * @param existingUserSession the user session a step-up continues (spec/03 §5), or {@code null}
   *     for a fresh login (a new user session is created)
   * @param ssoAuthentication true when a step-up asked for nothing (the level was already satisfied),
   *     the equivalent of Keycloak's {@code SSO_AUTH} note: {@code AUTH_TIME} stays untouched
   */
  Outcome complete(AuthenticationSessionModel authSession, UserSessionModel existingUserSession, boolean ssoAuthentication) {
    // Same preamble as AuthenticationProcessor.authenticationComplete() (before 26.8.3; from 26.8.3 on
    // the flow sets the level itself when the top-level flow succeeds).
    ServicesCompat.setAuthFlowLevelAuthenticatedToCurrentRequest(new AcrStore(session, authSession));
    AuthenticationManager.setClientScopesInSession(session, authSession);

    String nextRequiredAction =
        AuthenticationManager.nextRequiredAction(session, authSession, request, event);
    if (nextRequiredAction != null) {
      // Native required actions are run by the caller (RequiredActionDriver, spec/11 D1).
      // EXTENSION POINT (spec/03 §3.4): anything else becomes `redirect_to_web` via
      // RedirectToWebBuilder (PAR request_uri) in Phase 2; until then the caller reports access_denied.
      return new Outcome(null, null, nextRequiredAction, null);
    }

    // Note: newer Keycloak versions add LoginProtocol.authenticationComplete(authSession) here to
    // enforce single use of PAR request_uri values. Native requests never carry a PAR request_uri,
    // and the method does not exist in 26.8.x, so there is nothing to call.

    ClientModel client = authSession.getClient();
    // Read everything the code needs before attachSession(), which detaches the auth session tab.
    String nonce = authSession.getClientNote(OIDCLoginProtocol.NONCE_PARAM);
    String scope = authSession.getClientNote(OAuth2Constants.SCOPE);
    String resource = authSession.getClientNote(OAuth2Constants.RESOURCE);
    String codeChallenge = authSession.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_PARAM);
    String codeChallengeMethod = authSession.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_METHOD_PARAM);
    String dpopJkt = authSession.getClientNote(OIDCLoginProtocol.DPOP_JKT); // set when the login carried DPoP proofs (13 D3)
    String rootSessionId = authSession.getParentSession().getId();
    // Outcome of an application-initiated action (spec/21), set by AuthenticationManager.setKcActionStatus.
    String kcActionStatus = authSession.getClientNote(Constants.KC_ACTION_STATUS);
    int authTime =
        Optional.ofNullable(authSession.getClientNote(AuthenticationManager.AUTH_TIME_BROKER))
            .map(Integer::parseInt)
            .orElse(Time.currentTime());

    event.detail(Details.CODE_ID, rootSessionId);
    ClientSessionContext clientSessionCtx =
        AuthenticationProcessor.attachSession(authSession, existingUserSession, session, realm, connection, event);
    AuthenticatedClientSessionModel clientSession = clientSessionCtx.getClientSession();
    UserSessionModel userSession = clientSession.getUserSession();

    // redirectAfterSuccessfulFlow() equivalents (no identity/remember-me cookies for a native client).
    if (userSession.getState() != UserSessionModel.State.LOGGED_IN) {
      userSession.setState(UserSessionModel.State.LOGGED_IN);
    }
    if (ssoAuthentication) {
      clientSession.setNote(AuthenticationManager.SSO_AUTH, "true");
    } else {
      userSession.setNote(AuthenticationManager.AUTH_TIME, String.valueOf(authTime));
      clientSession.removeNote(AuthenticationManager.SSO_AUTH);
    }
    AuthenticationManager.logSuccess(session, authSession);
    clientSessionCtx.setAttribute(OIDCLoginProtocol.NONCE_PARAM, nonce);

    // OIDCLoginProtocol.authenticated() equivalent for response_type=code.
    String redirectUriParam = NativeAuthConfig.codeRedirectUri(realm, client);
    OAuth2Code codeData =
        ServicesCompat.newOAuth2Code(
            SecretGenerator.getInstance().generateSecureID(),
            client.getId(),
            Time.currentTime() + realm.getAccessCodeLifespan(),
            nonce,
            scope,
            resource,
            redirectUriParam,
            codeChallenge,
            codeChallengeMethod,
            dpopJkt,
            userSession.getId(),
            userSession.getUser().getId());
    String code = OAuth2CodeParser.persistCode(session, clientSession, codeData);

    event.session(userSession).user(userSession.getUser());
    log.debugf(
        "Issued native authorization code for user session %s (client %s, redirect_uri mode %s)",
        userSession.getId(), client.getClientId(), NativeAuthConfig.codeRedirectUriMode(realm));
    return new Outcome(code, userSession.getId(), null, kcActionStatus);
  }
}
