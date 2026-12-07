package io.phasetwo.keycloak.nativeauth.endpoint;

import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import io.phasetwo.keycloak.nativeauth.core.model.Metadata;
import io.phasetwo.keycloak.nativeauth.core.model.Protocol;
import io.phasetwo.keycloak.nativeauth.core.push.NativePushEnrolmentProvider;
import io.phasetwo.keycloak.nativeauth.core.spi.NativeAuthenticatorFactory;
import io.phasetwo.keycloak.nativeauth.core.spi.NativeRequiredActionFactory;
import io.phasetwo.keycloak.nativeauth.requiredactions.PasskeyRegistrationOptions;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.OPTIONS;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocolService;

/**
 * JAX-RS resource behind {@code /realms/{realm}/native-auth}: {@code GET /metadata}, {@code POST
 * /challenge} and the bearer-authenticated {@code POST /passkey/register/options|finish} (spec/03 §1,
 * §6), {@code POST /push/enroll/start} (§7 b, when the push bridge is installed) and the SSO cookie
 * session's {@code POST /sso-cookie/code}, {@code POST /sso-cookie}, {@code POST /sso-cookie/status}
 * and {@code POST /sso-cookie/logout} (spec/22 §6).
 */
public class NativeAuthResource {

  private final KeycloakSession session;

  public NativeAuthResource(KeycloakSession session) {
    this.session = session;
  }

  @GET
  @Path("metadata")
  @Produces(MediaType.APPLICATION_JSON)
  public Response metadata() {
    RealmModel realm = session.getContext().getRealm();
    URI baseUri = session.getContext().getUri().getBaseUri();

    Metadata m = new Metadata();
    m.setAuthorizationChallengeEndpoint(
        UriBuilder.fromUri(baseUri)
            .path("realms/{realm}/" + Protocol.RESOURCE_ID + "/challenge")
            .build(realm.getName())
            .toString());
    m.setTokenEndpoint(
        OIDCLoginProtocolService.tokenUrl(UriBuilder.fromUri(baseUri)).build(realm.getName()).toString());
    m.setAuthorizationEndpoint(
        OIDCLoginProtocolService.authUrl(UriBuilder.fromUri(baseUri)).build(realm.getName()).toString());
    m.setCodeExchange(NativeAuthConfig.codeExchangeMetadata(realm));
    m.setPasskey(
        new Metadata.Passkey(
            PasskeyRegistrationOptions.rpId(PasskeyRegistrationOptions.policy(realm), baseUri),
            realmPath(baseUri, realm, "passkey/register/options"),
            realmPath(baseUri, realm, "passkey/register/finish")));
    NativePushEnrolmentProvider push = session.getProvider(NativePushEnrolmentProvider.class);
    if (push != null) {
      // The push block exists only with the push-MFA bridge installed (spec/03 §1.1, §7.1).
      m.setPush(push.metadata(realm, baseUri));
    }
    m.setChallengeTypesSupported(installedChallengeTypes(realm));
    m.setFlowsSupported(NativeAuthConfig.flowsSupported(realm));
    // The challenge endpoint verifies proofs and binds auth_session/code to the key (spec/03 §8, 13 D3).
    m.setDpopSigningAlgValuesSupported(DPoPProofChecker.supportedAlgorithms(session));
    // A public document: any browser origin may read it (the web SDK, spec/22).
    return WebCors.anyOrigin(Responses.json(Response.Status.OK, m));
  }

  /** CORS preflights for browser clients (spec/22); the actual response decides the origin. */
  @OPTIONS
  @Path("{any: .*}")
  public Response preflight() {
    return WebCors.preflight(session);
  }

  @POST
  @Path("challenge")
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  @Produces(MediaType.APPLICATION_JSON)
  public Response challenge() {
    // Read the form through Keycloak's HttpRequest so the authenticators see the same parameters.
    MultivaluedMap<String, String> form = session.getContext().getHttpRequest().getDecodedFormParameters();
    if (form == null) form = new MultivaluedHashMap<>();
    ChallengeFlowDriver driver = new ChallengeFlowDriver(session);
    Response response = driver.handle(form);
    return WebCors.apply(session, driver.requestClient(), response);
  }

  /**
   * SSO cookie session, step 1 (spec/22 §6): trades a post-login {@code auth_session} for a one-time
   * code. Called by the web SDK with {@code fetch} (CORS, DPoP proof).
   */
  @POST
  @Path("sso-cookie/code")
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  @Produces(MediaType.APPLICATION_JSON)
  public Response ssoCookieCode() {
    SsoCookieEndpoint endpoint = new SsoCookieEndpoint(session);
    Response response = unguarded(() -> endpoint.code(form()));
    return WebCors.apply(session, endpoint.requestClient(), response);
  }

  /**
   * SSO cookie session, step 2 (spec/22 §6): sets Keycloak's browser cookies for the session. With
   * {@code response_mode=json} a credentialed {@code fetch} from the app's exact origin (JSON,
   * credentialed CORS); without it a top-level form POST (page or popup) that returns to the app.
   */
  @POST
  @Path("sso-cookie")
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  public Response ssoCookie() {
    return unguarded(() -> new SsoCookieEndpoint(session).cookie(form()));
  }

  /**
   * SSO cookie session (spec/22 §6.4): whether the browser kept the cookie for the app's user session.
   * A credentialed {@code fetch} from the app's exact origin; answers a boolean only.
   */
  @POST
  @Path("sso-cookie/status")
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  @Produces(MediaType.APPLICATION_JSON)
  public Response ssoCookieStatus() {
    return unguarded(() -> new SsoCookieEndpoint(session).status(form()));
  }

  /** Credentialed preflights of the SSO cookie session's fetch requests (spec/22 §6). */
  @OPTIONS
  @Path("sso-cookie")
  public Response ssoCookiePreflight() {
    return WebCors.credentialedPreflight(session, origin -> SsoCookieEndpoint.isAppOrigin(session, origin));
  }

  @OPTIONS
  @Path("sso-cookie/status")
  public Response ssoCookieStatusPreflight() {
    return ssoCookiePreflight();
  }

  /** SSO cookie session (spec/22 §6.6): signing out ends the whole user session, not only the app's part. */
  @POST
  @Path("sso-cookie/logout")
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  @Produces(MediaType.APPLICATION_JSON)
  public Response ssoCookieLogout() {
    SsoCookieEndpoint endpoint = new SsoCookieEndpoint(session);
    Response response = unguarded(() -> endpoint.logout(form()));
    return WebCors.apply(session, endpoint.requestClient(), response);
  }

  private MultivaluedMap<String, String> form() {
    MultivaluedMap<String, String> form = session.getContext().getHttpRequest().getDecodedFormParameters();
    return form == null ? new MultivaluedHashMap<>() : form;
  }

  /** Passkey registration for an already authenticated user (spec/03 §6 step 1). */
  @POST
  @Path("passkey/register/options")
  @Produces(MediaType.APPLICATION_JSON)
  public Response passkeyRegisterOptions() {
    return guarded(() -> new PasskeyRegistrationDriver(session).options());
  }

  /** Passkey registration for an already authenticated user (spec/03 §6 step 3). */
  @POST
  @Path("passkey/register/finish")
  @Consumes(MediaType.APPLICATION_JSON)
  @Produces(MediaType.APPLICATION_JSON)
  public Response passkeyRegisterFinish(String body) {
    return guarded(() -> new PasskeyRegistrationDriver(session).finish(body));
  }

  /** In-app push-MFA enrolment (spec/03 §7 step (b)): bearer/DPoP token of a native login. */
  @POST
  @Path("push/enroll/start")
  @Produces(MediaType.APPLICATION_JSON)
  public Response pushEnrollStart() {
    return guarded(() -> new PasskeyRegistrationDriver(session).pushEnrollStart());
  }

  private Response guarded(java.util.function.Supplier<Response> action) {
    return WebCors.apply(session, null, unguarded(action));
  }

  private static Response unguarded(java.util.function.Supplier<Response> action) {
    try {
      return action.get();
    } catch (NativeAuthException e) {
      return e.toResponse();
    } catch (RuntimeException e) {
      org.jboss.logging.Logger.getLogger(NativeAuthResource.class).error("Unexpected error in native-auth endpoint", e);
      return Responses.error(Response.Status.INTERNAL_SERVER_ERROR, Protocol.ERR_SERVER_ERROR, "Unexpected server error");
    }
  }

  private static String realmPath(URI baseUri, RealmModel realm, String suffix) {
    return UriBuilder.fromUri(baseUri)
        .path("realms/{realm}/" + Protocol.RESOURCE_ID + "/" + suffix)
        .build(realm.getName())
        .toString();
  }

  /**
   * Challenge types of the installed native authenticators and native required actions, sorted; an
   * authenticator whose type needs realm configuration is listed only when the realm has it.
   */
  private List<ChallengeType> installedChallengeTypes(RealmModel realm) {
    List<ChallengeType> types = new ArrayList<>();
    Stream.concat(
            session.getKeycloakSessionFactory().getProviderFactoriesStream(Authenticator.class)
                .filter(f -> f instanceof NativeAuthenticatorFactory nf && nf.advertisedFor(session, realm))
                .map(f -> ((NativeAuthenticatorFactory) f).challengeType()),
            session.getKeycloakSessionFactory().getProviderFactoriesStream(RequiredActionProvider.class)
                .filter(f -> f instanceof NativeRequiredActionFactory)
                .map(f -> ((NativeRequiredActionFactory) f).challengeType()))
        .distinct()
        .sorted()
        .forEach(types::add);
    return types;
  }
}
