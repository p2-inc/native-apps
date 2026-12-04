package io.phasetwo.keycloak.nativeauth.demo;

import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminRealmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminToken;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.baseUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.params;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.realmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.challengeId;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.claims;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * The SSO cookie session (spec/22 §6): a web client with {@code native-auth.web-sso-cookie=true}
 * ({@code demo-web-sso}) trades its post-login {@code auth_session} for a one-time code and the
 * browser posts it to Keycloak in a top-level navigation, which sets {@code KEYCLOAK_IDENTITY} for the
 * same user session. Another browser app ({@code web-app}) then signs in without a prompt, the browser
 * fallback skips the login, and signing out ends the browser session too.
 *
 * <p>Recorded as transcripts (the web SDK replays the {@code /sso-cookie/code} and {@code
 * /sso-cookie/logout} exchanges); the navigations are made with a plain HTTP client that keeps
 * cookies and sends {@code Origin} like a browser, and are not part of the replayed contract. Own users
 * ({@code sso-hana}, {@code sso-ivan}), created here and deleted afterwards.
 */
@ExtendWith(TranscriptRecorder.class)
class SsoCookieIT {

  static final String CLIENT = "demo-web-sso";
  static final String CLIENT_OFF = WebClientIT.WEB_CLIENT;
  static final String ORIGIN = WebClientIT.WEB_ORIGIN;
  static final String CALLBACK = ORIGIN + "/callback.html";
  static final String OTHER_APP = "web-app";
  static final String OTHER_APP_CALLBACK = "http://localhost:3000/callback";
  static final String HANA = "sso-hana";
  static final String IVAN = "sso-ivan";

  @BeforeAll
  static void users() {
    baseUrl();
    createUser(HANA, "Hana", "hana-password");
    createUser(IVAN, "Ivan", "ivan-password");
  }

  @AfterAll
  static void deleteUsers() {
    for (String username : List.of(HANA, IVAN)) {
      given().auth().oauth2(adminToken()).delete(adminRealmUrl() + "/users/" + Admin.userId(username)).then().statusCode(204);
    }
  }

  static void createUser(String username, String firstName, String password) {
    String body =
        "{\"username\":\"" + username + "\",\"enabled\":true,\"email\":\"" + username + "@example.com\",\"emailVerified\":true,"
            + "\"firstName\":\"" + firstName + "\",\"lastName\":\"Example\","
            + "\"credentials\":[{\"type\":\"password\",\"value\":\"" + password + "\",\"temporary\":false}]}";
    given().auth().oauth2(adminToken()).contentType("application/json").body(body).post(adminRealmUrl() + "/users").then().statusCode(201);
  }

  // ---------------------------------------------------------------------------------------------
  // The web SDK's requests (recorded)

  static String challengeUrl() {
    return realmUrl() + "/native-auth/challenge";
  }

  static String tokenUrl() {
    return realmUrl() + "/protocol/openid-connect/token";
  }

  static String codeUrl() {
    return realmUrl() + "/native-auth/sso-cookie/code";
  }

  static String cookieUrl() {
    return realmUrl() + "/native-auth/sso-cookie";
  }

  static String logoutUrl() {
    return realmUrl() + "/native-auth/sso-cookie/logout";
  }

  static Response post(String url, Map<String, String> form, DPoPProofs key) {
    var request = given().header("Origin", ORIGIN).accept("application/json").contentType("application/x-www-form-urlencoded; charset=UTF-8").formParams(form);
    if (key != null) request = request.header("DPoP", key.proof("POST", url));
    return request.post(url).andReturn();
  }

  /** What the SDK holds after a login: the DPoP key, the tokens and the post-login auth_session. */
  record Session(DPoPProofs key, String authSession, String accessToken, String refreshToken) {
    String sid() {
      return claims(accessToken).getString("sid");
    }
  }

  /** A password login with DPoP proofs on every request, as the web SDK sends it. */
  static Session login(String clientId, String username, String password) {
    return login(clientId, username, password, new DPoPProofs());
  }

  /** A password login; {@code key} {@code null} logs in without DPoP ({@code dpop: 'disabled'}). */
  static Session login(String clientId, String username, String password, DPoPProofs key) {
    Pkce pkce = Pkce.s256();
    Response r =
        post(
            challengeUrl(),
            params("client_id", clientId, "response_type", "code", "scope", "openid profile", "code_challenge", pkce.challenge(), "code_challenge_method", "S256"),
            key);
    r = post(challengeUrl(), params("auth_session", r.jsonPath().getString("auth_session"), "challenge_type", "username", "challenge_id", challengeId(r, "username"), "username", username), key);
    r = post(challengeUrl(), params("auth_session", r.jsonPath().getString("auth_session"), "challenge_type", "password", "challenge_id", challengeId(r, "password"), "password", password), key);
    assertEquals(200, r.statusCode(), r.asString());
    Response tokens =
        post(tokenUrl(), params("grant_type", "authorization_code", "client_id", clientId, "code", r.jsonPath().getString("authorization_code"), "code_verifier", pkce.verifier()), key);
    assertEquals(200, tokens.statusCode(), tokens.asString());
    assertEquals(key == null ? "Bearer" : "DPoP", tokens.jsonPath().getString("token_type"));
    return new Session(key, r.jsonPath().getString("auth_session"), tokens.jsonPath().getString("access_token"), tokens.jsonPath().getString("refresh_token"));
  }

  static Response mint(String clientId, Session s, Pkce pkce, DPoPProofs key) {
    return post(codeUrl(), params("client_id", clientId, "auth_session", s.authSession(), "code_challenge", pkce.challenge(), "code_challenge_method", "S256"), key);
  }

  // ---------------------------------------------------------------------------------------------
  // The browser (not recorded)

  /** A browser: keeps cookies, follows nothing on its own, sends {@code Origin} on form posts. */
  static final class Browser {
    private final HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
    final Map<String, String> cookies = new LinkedHashMap<>();

    HttpResponse<String> get(String url) {
      return send(HttpRequest.newBuilder(URI.create(url)).GET());
    }

    /** A form POST navigation; {@code origin} {@code null} sends no Origin header. */
    HttpResponse<String> post(String url, Map<String, String> form, String origin) {
      StringBuilder body = new StringBuilder();
      form.forEach((k, v) -> body.append(body.length() == 0 ? "" : "&").append(k).append('=').append(URLEncoder.encode(v, StandardCharsets.UTF_8)));
      HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body.toString()));
      if (origin != null) request.header("Origin", origin);
      return send(request);
    }

    HttpResponse<String> postForm(String url, String form) {
      return send(HttpRequest.newBuilder(URI.create(url)).header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(form)));
    }

    boolean signedIn() {
      return cookies.containsKey("KEYCLOAK_IDENTITY");
    }

    /** The {@code Cookie} header this browser sends to Keycloak, {@code null} without cookies. */
    String cookieHeader() {
      return cookies.isEmpty() ? null : String.join("; ", cookies.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).toList());
    }

    /** Keeps the cookies of a response, as a browser that accepts them does. */
    void keep(List<String> setCookies) {
      for (String header : setCookies) {
        String pair = header.split(";", 2)[0];
        int eq = pair.indexOf('=');
        if (eq <= 0) continue;
        String name = pair.substring(0, eq).trim();
        String value = pair.substring(eq + 1).trim();
        if (value.isEmpty() || header.contains("Max-Age=0")) cookies.remove(name);
        else cookies.put(name, value);
      }
    }

    private HttpResponse<String> send(HttpRequest.Builder request) {
      String cookie = cookieHeader();
      if (cookie != null) request.header("Cookie", cookie);
      try {
        HttpResponse<String> response = client.send(request.build(), HttpResponse.BodyHandlers.ofString());
        keep(response.headers().allValues("set-cookie"));
        return response;
      } catch (IOException e) {
        throw new java.io.UncheckedIOException(e);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException(e);
      }
    }
  }

  /** The SDK's navigation: posts the code from the app's origin (or {@code origin}). */
  static HttpResponse<String> setCookie(Browser browser, JsonPath minted, Pkce pkce, String state, String origin) {
    return browser.post(
        minted.getString("cookie_endpoint"),
        params("client_id", CLIENT, "sso_code", minted.getString("sso_code"), "code_verifier", pkce.verifier(), "redirect_uri", minted.getString("redirect_uri"), "state", state),
        origin);
  }

  static String statusUrl() {
    return realmUrl() + "/native-auth/sso-cookie/status";
  }

  /**
   * The SDK's credentialed {@code fetch} (recorded): a form POST from {@code origin} ({@code null}
   * sends none) that carries the browser's cookies and keeps the ones the response sets. The {@code
   * Cookie} and {@code Set-Cookie} headers are not part of the transcript.
   */
  static Response credentialedPost(Browser browser, String url, Map<String, String> form, String origin) {
    var request = given().accept("application/json").contentType("application/x-www-form-urlencoded; charset=UTF-8").formParams(form);
    if (origin != null) request = request.header("Origin", origin);
    String cookie = browser.cookieHeader();
    if (cookie != null) request = request.header("Cookie", cookie);
    Response response = request.post(url).andReturn();
    browser.keep(response.headers().getValues("Set-Cookie"));
    return response;
  }

  /** The fetch form of the cookie request ({@code response_mode=json}). */
  static Response fetchCookie(Browser browser, JsonPath minted, Pkce pkce, String origin) {
    return credentialedPost(
        browser,
        minted.getString("cookie_endpoint"),
        params("client_id", CLIENT, "sso_code", minted.getString("sso_code"), "code_verifier", pkce.verifier(), "redirect_uri", minted.getString("redirect_uri"), "response_mode", "json"),
        origin);
  }

  /** The status check: does the browser carry Keycloak's cookie for {@code sid}? */
  static Response status(Browser browser, String sid, String origin) {
    return credentialedPost(browser, statusUrl(), params("client_id", CLIENT, "sid", sid), origin);
  }

  /** A credentialed CORS answer readable by the app's origin only. */
  static void assertReadableByTheApp(Response r) {
    assertEquals(ORIGIN, r.header("Access-Control-Allow-Origin"), r.headers().toString());
    assertEquals("true", r.header("Access-Control-Allow-Credentials"));
    assertTrue(r.headers().getValues("Vary").stream().anyMatch(v -> v.contains("Origin")), r.headers().toString());
  }

  /** The cookies' attributes without their values or lifetimes, to compare two ways of setting them. */
  static List<String> cookieAttributes(List<String> setCookies) {
    return setCookies.stream()
        .map(h -> {
          String[] parts = h.split(";");
          String name = parts[0].split("=", 2)[0].trim();
          return name + java.util.Arrays.stream(parts).skip(1).map(String::trim).filter(a -> !a.startsWith("Max-Age") && !a.startsWith("Expires")).sorted().toList();
        })
        .filter(c -> c.startsWith("KEYCLOAK_"))
        .sorted()
        .toList();
  }

  static String location(HttpResponse<String> response) {
    return response.headers().firstValue("Location").orElseThrow(() -> new AssertionError("no Location: HTTP " + response.statusCode() + " " + response.body()));
  }

  static String query(String url, String name) {
    Matcher m = Pattern.compile("[?&]" + name + "=([^&#]*)").matcher(url);
    return m.find() ? URLDecoder.decode(m.group(1), StandardCharsets.UTF_8) : null;
  }

  /**
   * Another app of the realm signs in through the browser with {@code prompt=none}: the authorization
   * endpoint's answer, then the tokens when it issued a code ({@code null} otherwise).
   */
  static JsonPath otherAppSignsIn(Browser browser) {
    Pkce pkce = Pkce.s256();
    HttpResponse<String> auth =
        browser.get(
            realmUrl() + "/protocol/openid-connect/auth?client_id=" + OTHER_APP + "&response_type=code&scope=openid&prompt=none&state=other"
                + "&redirect_uri=" + URLEncoder.encode(OTHER_APP_CALLBACK, StandardCharsets.UTF_8)
                + "&code_challenge=" + pkce.challenge() + "&code_challenge_method=S256");
    String location = location(auth);
    assertTrue(location.startsWith(OTHER_APP_CALLBACK), location);
    String code = query(location, "code");
    if (code == null) {
      return JsonPath.from("{\"error\":\"" + query(location, "error") + "\"}");
    }
    HttpResponse<String> tokens =
        browser.postForm(
            tokenUrl(),
            "grant_type=authorization_code&client_id=" + OTHER_APP + "&code=" + URLEncoder.encode(code, StandardCharsets.UTF_8)
                + "&code_verifier=" + pkce.verifier() + "&redirect_uri=" + URLEncoder.encode(OTHER_APP_CALLBACK, StandardCharsets.UTF_8));
    assertEquals(200, tokens.statusCode(), tokens.body());
    return JsonPath.from(tokens.body());
  }

  static List<Map<String, Object>> userSessions(String username) {
    return given().auth().oauth2(adminToken()).get(adminRealmUrl() + "/users/" + Admin.userId(username) + "/sessions").then().statusCode(200).extract().jsonPath().getList("$");
  }

  // ---------------------------------------------------------------------------------------------

  @Test
  void aSignedInWebAppSetsTheBrowserSessionOfItsOwnUserSession() {
    Session hana = login(CLIENT, HANA, "hana-password");
    Pkce pkce = Pkce.s256();
    Response minted = mint(CLIENT, hana, pkce, hana.key());
    assertEquals(200, minted.statusCode(), minted.asString());
    assertEquals(ORIGIN, minted.header("Access-Control-Allow-Origin"), "the SPA reads the answer");
    assertEquals("no-store", minted.header("Cache-Control"));
    assertNotNull(minted.jsonPath().getString("sso_code"));
    assertEquals(60, minted.jsonPath().getInt("expires_in"));
    assertEquals(cookieUrl(), minted.jsonPath().getString("cookie_endpoint"));
    assertEquals(CALLBACK, minted.jsonPath().getString("redirect_uri"));

    Browser browser = new Browser();
    HttpResponse<String> set = setCookie(browser, minted.jsonPath(), pkce, "s1", ORIGIN);
    assertEquals(303, set.statusCode(), set.body());
    assertEquals(CALLBACK + "?sso_cookie=set&state=s1", location(set));
    assertTrue(browser.signedIn(), "KEYCLOAK_IDENTITY set: " + browser.cookies.keySet());
    assertTrue(browser.cookies.containsKey("KEYCLOAK_SESSION"), browser.cookies.keySet().toString());

    // Another app of the realm signs in without a prompt, into the same user session.
    JsonPath other = otherAppSignsIn(browser);
    assertNull(other.getString("error"), other.prettify());
    assertEquals(hana.sid(), claims(other.getString("access_token")).getString("sid"));
    assertEquals(HANA, claims(other.getString("access_token")).getString("preferred_username"));
    List<Map<String, Object>> sessions = userSessions(HANA);
    assertEquals(1, sessions.size(), "no second user session: " + sessions);
    @SuppressWarnings("unchecked")
    Map<String, String> clients = (Map<String, String>) sessions.get(0).get("clients");
    assertTrue(clients.containsValue(CLIENT) && clients.containsValue(OTHER_APP), "both apps in the session: " + clients);
  }

  @Test
  void theCodeIsSingleUseAndBoundToTheVerifierTheSdkKeeps() {
    Session hana = login(CLIENT, HANA, "hana-password");
    Pkce pkce = Pkce.s256();
    JsonPath minted = mint(CLIENT, hana, pkce, hana.key()).jsonPath();

    Browser browser = new Browser();
    HttpResponse<String> wrong = setCookie(browser, minted, Pkce.s256(), "s2", ORIGIN);
    assertEquals(303, wrong.statusCode());
    assertEquals("invalid_grant", query(location(wrong), "error"), location(wrong));
    assertEquals("s2", query(location(wrong), "state"));
    assertFalse(browser.signedIn());
    // The failed attempt used the code up.
    HttpResponse<String> retry = setCookie(browser, minted, pkce, "s2", ORIGIN);
    assertEquals("invalid_grant", query(location(retry), "error"), location(retry));
    assertFalse(browser.signedIn());

    Pkce second = Pkce.s256();
    JsonPath again = mint(CLIENT, hana, second, hana.key()).jsonPath();
    assertEquals("set", query(location(setCookie(browser, again, second, "s3", ORIGIN)), "sso_cookie"));
    assertTrue(browser.signedIn());
    HttpResponse<String> replay = setCookie(new Browser(), again, second, "s3", ORIGIN);
    assertEquals("invalid_grant", query(location(replay), "error"), location(replay));
  }

  @Test
  void anotherOriginCannotPlantItsSessionInTheBrowser() {
    // ivan signs in to the app himself and mints a code for his own session...
    Session ivan = login(CLIENT, IVAN, "ivan-password");
    Pkce pkce = Pkce.s256();
    JsonPath minted = mint(CLIENT, ivan, pkce, ivan.key()).jsonPath();

    // ...but a page of his own cannot make the victim's browser post it: the browser sends its Origin.
    for (String origin : new String[] {WebClientIT.OTHER_ORIGIN, "null", null, "http://localhost:5174"}) {
      Browser victim = new Browser();
      HttpResponse<String> r = setCookie(victim, minted, pkce, "s4", origin);
      assertEquals(303, r.statusCode(), "Origin " + origin + ": " + r.body());
      assertEquals("access_denied", query(location(r), "error"), "Origin " + origin + ": " + location(r));
      assertFalse(victim.signedIn(), "no cookie for Origin " + origin);
    }

    // Nothing goes back to a URI that is not the client's exact fallback redirect URI.
    Browser victim = new Browser();
    Map<String, String> form =
        params("client_id", CLIENT, "sso_code", minted.getString("sso_code"), "code_verifier", pkce.verifier(), "redirect_uri", ORIGIN + "/other.html", "state", "s5");
    HttpResponse<String> r = victim.post(cookieUrl(), form, ORIGIN);
    assertEquals(400, r.statusCode(), r.body());
    assertTrue(r.headers().firstValue("Location").isEmpty());
    assertFalse(victim.signedIn());
  }

  @Test
  void theSettingIsOffByDefaultAndTheCodeNeedsTheSessionsKey() {
    Session offClient = login(CLIENT_OFF, HANA, "hana-password");
    Response off = mint(CLIENT_OFF, offClient, Pkce.s256(), offClient.key());
    assertEquals(403, off.statusCode(), off.asString());
    assertEquals("unauthorized_client", off.jsonPath().getString("error"));
    assertEquals(ORIGIN, off.header("Access-Control-Allow-Origin"));
    Response offLogout = post(logoutUrl(), params("client_id", CLIENT_OFF, "auth_session", offClient.authSession()), offClient.key());
    assertEquals(403, offLogout.statusCode(), offLogout.asString());
    // A browser post for a client with the setting off returns an error to the app.
    HttpResponse<String> offCookie =
        new Browser().post(cookieUrl(), params("client_id", CLIENT_OFF, "sso_code", "x", "code_verifier", Pkce.s256().verifier(), "redirect_uri", CALLBACK), ORIGIN);
    assertEquals("unauthorized_client", query(location(offCookie), "error"), location(offCookie));

    Session hana = login(CLIENT, HANA, "hana-password");
    // The auth_session is bound to the login's DPoP key: no proof, or another key, is refused.
    Response noProof = mint(CLIENT, hana, Pkce.s256(), null);
    assertEquals(400, noProof.statusCode(), noProof.asString());
    assertEquals("invalid_session", noProof.jsonPath().getString("error"));
    Response otherKey = mint(CLIENT, hana, Pkce.s256(), new DPoPProofs());
    assertEquals("invalid_session", otherKey.jsonPath().getString("error"), otherKey.asString());
    // Another client's auth_session.
    Response otherClient = mint(CLIENT, offClient, Pkce.s256(), offClient.key());
    assertEquals("invalid_session", otherClient.jsonPath().getString("error"), otherClient.asString());
    // An auth_session of a login still in progress.
    Response inFlow =
        post(challengeUrl(), params("client_id", CLIENT, "response_type", "code", "scope", "openid profile", "code_challenge", Pkce.s256().challenge(), "code_challenge_method", "S256"), hana.key());
    Response inFlowMint = mint(CLIENT, new Session(hana.key(), inFlow.jsonPath().getString("auth_session"), null, null), Pkce.s256(), hana.key());
    assertEquals("invalid_session", inFlowMint.jsonPath().getString("error"), inFlowMint.asString());
    // S256 only.
    Response noChallenge = post(codeUrl(), params("client_id", CLIENT, "auth_session", hana.authSession()), hana.key());
    assertEquals(400, noChallenge.statusCode(), noChallenge.asString());
    assertEquals("invalid_request", noChallenge.jsonPath().getString("error"));
  }

  @Test
  void aSessionWithoutDPoPGetsNoCodeUnlessTheClientAllowsIt() {
    Session bearer = login(CLIENT, IVAN, "ivan-password", null);
    Response refused = mint(CLIENT, bearer, Pkce.s256(), null);
    assertEquals(400, refused.statusCode(), refused.asString());
    assertEquals("invalid_dpop_proof", refused.jsonPath().getString("error"));
    assertEquals(ORIGIN, refused.header("Access-Control-Allow-Origin"));

    setClientAttribute(CLIENT, "native-auth.web-sso-cookie-allow-without-dpop", "true");
    try {
      Response allowed = mint(CLIENT, bearer, Pkce.s256(), null);
      assertEquals(200, allowed.statusCode(), allowed.asString());
      assertNotNull(allowed.jsonPath().getString("sso_code"));
    } finally {
      setClientAttribute(CLIENT, "native-auth.web-sso-cookie-allow-without-dpop", "false");
    }
  }

  /** Sets ({@code value} non-null) or removes a client attribute through the admin API. */
  static void setClientAttribute(String clientId, String name, String value) {
    JsonPath client = given().auth().oauth2(adminToken()).queryParam("clientId", clientId).get(adminRealmUrl() + "/clients").then().statusCode(200).extract().jsonPath();
    Map<String, Object> representation = new LinkedHashMap<>(client.getMap("[0]"));
    @SuppressWarnings("unchecked")
    Map<String, Object> attributes = new LinkedHashMap<>((Map<String, Object>) representation.getOrDefault("attributes", Map.of()));
    if (value == null) attributes.remove(name);
    else attributes.put(name, value);
    representation.put("attributes", attributes);
    given().auth().oauth2(adminToken()).contentType("application/json").body(representation).put(adminRealmUrl() + "/clients/" + representation.get("id")).then().statusCode(204);
  }

  @Test
  void theBrowserFallbackSkipsTheLoginOnceTheCookieIsSet() {
    Session hana = login(CLIENT, HANA, "hana-password");
    Pkce pkce = Pkce.s256();
    Browser browser = new Browser();
    assertEquals("set", query(location(setCookie(browser, mint(CLIENT, hana, pkce, hana.key()).jsonPath(), pkce, "s6", ORIGIN)), "sso_cookie"));

    // An action without a native variant continues in the browser (spec/21)...
    Pkce action = Pkce.s256();
    Response r = profileAction(hana, action);
    assertEquals(CALLBACK, r.jsonPath().getString("redirect_uri"));
    String state = r.jsonPath().getString("state");

    // ...and the popup goes straight to the profile page: no username or password form.
    HttpResponse<String> page =
        browser.get(realmUrl() + "/protocol/openid-connect/auth?client_id=" + CLIENT + "&request_uri=" + URLEncoder.encode(r.jsonPath().getString("request_uri"), StandardCharsets.UTF_8));
    for (int hops = 0; page.statusCode() == 302 && hops < 3; hops++) page = browser.get(location(page));
    assertEquals(200, page.statusCode(), page.body());
    assertTrue(page.body().contains("firstName"), "the profile form: " + page.body());
    assertFalse(page.body().contains("name=\"password\""), "no password prompt: " + page.body());

    Matcher action1 = Pattern.compile("action=\"([^\"]+)\"").matcher(page.body());
    assertTrue(action1.find());
    HttpResponse<String> done =
        browser.postForm(action1.group(1).replace("&amp;", "&"), "username=" + HANA + "&email=" + HANA + "%40example.com&firstName=Hana&lastName=Example");
    String callback = location(done);
    assertTrue(callback.startsWith(CALLBACK + "?"), callback);
    assertEquals(state, query(callback, "state"));
    assertEquals("success", query(callback, "kc_action_status"));
    Response tokens =
        post(tokenUrl(), params("grant_type", "authorization_code", "client_id", CLIENT, "code", query(callback, "code"), "code_verifier", action.verifier(), "redirect_uri", CALLBACK), hana.key());
    assertEquals(200, tokens.statusCode(), tokens.asString());
    assertEquals(hana.sid(), claims(tokens.jsonPath().getString("access_token")).getString("sid"), "still the same user session");
  }

  /** A step-up with {@code kc_action=UPDATE_PROFILE}, which continues in the browser (spec/21). */
  static Response profileAction(Session s, Pkce pkce) {
    Response r =
        post(
            challengeUrl(),
            params(
                "auth_session", s.authSession(), "client_id", CLIENT, "response_type", "code", "scope", "openid profile",
                "code_challenge", pkce.challenge(), "code_challenge_method", "S256", "kc_action", "UPDATE_PROFILE"),
            s.key());
    assertEquals(403, r.statusCode(), r.asString());
    assertEquals("redirect_to_web", r.jsonPath().getString("error"));
    return r;
  }

  @Test
  void theFallbackPopupSetsTheCookieOnItsWayToKeycloaksPage() {
    // The page was reloaded since the login, or the app never set the cookie: the popup of the
    // fallback posts the code first and then continues to the pushed authorization request.
    Session hana = login(CLIENT, HANA, "hana-password");
    Response r = profileAction(hana, Pkce.s256());
    String requestUri = r.jsonPath().getString("request_uri");
    Pkce pkce = Pkce.s256();
    JsonPath minted = mint(CLIENT, hana, pkce, hana.key()).jsonPath();

    Browser popup = new Browser();
    Map<String, String> form =
        params("client_id", CLIENT, "sso_code", minted.getString("sso_code"), "code_verifier", pkce.verifier(), "redirect_uri", CALLBACK, "request_uri", requestUri);
    HttpResponse<String> set = popup.post(cookieUrl(), form, ORIGIN);
    assertEquals(303, set.statusCode(), set.body());
    assertEquals(realmUrl() + "/protocol/openid-connect/auth?client_id=" + CLIENT + "&request_uri=" + URLEncoder.encode(requestUri, StandardCharsets.UTF_8), location(set));
    assertTrue(popup.signedIn());
    HttpResponse<String> page = popup.get(location(set));
    for (int hops = 0; page.statusCode() == 302 && hops < 3; hops++) page = popup.get(location(page));
    assertTrue(page.body().contains("firstName"), "the profile form: " + page.body());
    assertFalse(page.body().contains("name=\"password\""), "no password prompt");

    // A code that does not work still continues: Keycloak asks for the password as before.
    Response again = profileAction(hana, Pkce.s256());
    Browser other = new Browser();
    form.put("request_uri", again.jsonPath().getString("request_uri"));
    HttpResponse<String> failed = other.post(cookieUrl(), form, ORIGIN);
    assertEquals(303, failed.statusCode(), failed.body());
    assertTrue(location(failed).startsWith(realmUrl() + "/protocol/openid-connect/auth?"), location(failed));
    assertFalse(other.signedIn());
    HttpResponse<String> login = other.get(location(failed));
    for (int hops = 0; login.statusCode() == 302 && hops < 3; hops++) login = other.get(location(login));
    assertTrue(login.body().contains("name=\"password\""), "the login form: " + login.body());
  }

  @Test
  void signingOutEndsTheBrowserSessionToo() {
    Session hana = login(CLIENT, HANA, "hana-password");
    Pkce pkce = Pkce.s256();
    Browser browser = new Browser();
    assertEquals("set", query(location(setCookie(browser, mint(CLIENT, hana, pkce, hana.key()).jsonPath(), pkce, "s7", ORIGIN)), "sso_cookie"));
    assertNull(otherAppSignsIn(browser).getString("error"));

    // The SDK's sign-out: end the user session (every app in it), then revoke the refresh token.
    Response logout = post(logoutUrl(), params("client_id", CLIENT, "auth_session", hana.authSession()), hana.key());
    assertEquals(204, logout.statusCode(), logout.asString());
    assertEquals(ORIGIN, logout.header("Access-Control-Allow-Origin"));
    Response revoke = post(realmUrl() + "/protocol/openid-connect/revoke", params("client_id", CLIENT, "token", hana.refreshToken(), "token_type_hint", "refresh_token"), hana.key());
    assertEquals(200, revoke.statusCode(), revoke.asString());

    assertEquals("login_required", otherAppSignsIn(browser).getString("error"), "the browser is signed out");
    assertTrue(userSessions(HANA).stream().noneMatch(s -> hana.sid().equals(s.get("id"))), "the user session ended");
    Response afterwards = mint(CLIENT, hana, Pkce.s256(), hana.key());
    assertEquals("invalid_session", afterwards.jsonPath().getString("error"), afterwards.asString());
  }

  // ---------------------------------------------------------------------------------------------
  // The fetch form (spec/22 §6.3, the SDK's default) and the status check (§6.4)

  @Test
  void theFetchFormSetsTheCookieOfTheSameUserSessionWithoutANavigation() {
    Session hana = login(CLIENT, HANA, "hana-password");
    Browser browser = new Browser();
    Response before = status(browser, hana.sid(), ORIGIN);
    assertEquals(200, before.statusCode(), before.asString());
    assertFalse(before.jsonPath().getBoolean("active"), "no cookie yet");
    assertReadableByTheApp(before);

    Pkce pkce = Pkce.s256();
    JsonPath minted = mint(CLIENT, hana, pkce, hana.key()).jsonPath();
    Response set = fetchCookie(browser, minted, pkce, ORIGIN);
    assertEquals(200, set.statusCode(), set.asString());
    assertEquals("set", set.jsonPath().getString("sso_cookie"));
    assertEquals("no-store", set.header("Cache-Control"));
    assertReadableByTheApp(set);
    assertTrue(browser.signedIn(), "KEYCLOAK_IDENTITY set: " + browser.cookies.keySet());
    assertTrue(browser.cookies.containsKey("KEYCLOAK_SESSION"), browser.cookies.keySet().toString());

    // The browser kept it: the status check says so for this session.
    Response after = status(browser, hana.sid(), ORIGIN);
    assertEquals(200, after.statusCode(), after.asString());
    assertTrue(after.jsonPath().getBoolean("active"));
    assertReadableByTheApp(after);

    // The same cookies, with the same attributes, as the navigation form sets.
    Pkce nav = Pkce.s256();
    HttpResponse<String> navigation = setCookie(new Browser(), mint(CLIENT, hana, nav, hana.key()).jsonPath(), nav, "s8", ORIGIN);
    assertEquals(303, navigation.statusCode(), navigation.body());
    assertEquals(cookieAttributes(navigation.headers().allValues("set-cookie")), cookieAttributes(set.headers().getValues("Set-Cookie")));

    // Another app of the realm joins the same user session without a prompt: no second session.
    int sessionsBefore = userSessions(HANA).size();
    JsonPath other = otherAppSignsIn(browser);
    assertNull(other.getString("error"), other.prettify());
    assertEquals(hana.sid(), claims(other.getString("access_token")).getString("sid"));
    List<Map<String, Object>> sessions = userSessions(HANA);
    assertEquals(sessionsBefore, sessions.size(), "no second user session: " + sessions);
    @SuppressWarnings("unchecked")
    Map<String, String> clients =
        (Map<String, String>) sessions.stream().filter(x -> hana.sid().equals(x.get("id"))).findFirst().orElseThrow().get("clients");
    assertTrue(clients.containsValue(CLIENT) && clients.containsValue(OTHER_APP), "both apps in the session: " + clients);
  }

  @Test
  void theFetchFormRefusesAnotherOriginAndAUsedCodeWithErrorsOnlyTheAppCanRead() {
    Session ivan = login(CLIENT, IVAN, "ivan-password");
    Pkce pkce = Pkce.s256();
    JsonPath minted = mint(CLIENT, ivan, pkce, ivan.key()).jsonPath();

    // Another origin, an opaque origin, none, another port: refused before the code is touched, and
    // the answer has no CORS headers, so the other page cannot read it.
    for (String origin : new String[] {WebClientIT.OTHER_ORIGIN, "null", null, "http://localhost:5174"}) {
      Browser victim = new Browser();
      Response r = fetchCookie(victim, minted, pkce, origin);
      assertEquals(403, r.statusCode(), "Origin " + origin + ": " + r.asString());
      assertEquals("access_denied", r.jsonPath().getString("error"));
      assertNull(r.header("Access-Control-Allow-Origin"), "Origin " + origin);
      assertNull(r.header("Access-Control-Allow-Credentials"), "Origin " + origin);
      assertFalse(victim.signedIn(), "no cookie for Origin " + origin);
    }

    // The code survived those (they never reached it): the app's own request uses it...
    Browser browser = new Browser();
    Response wrongVerifier = fetchCookie(browser, minted, Pkce.s256(), ORIGIN);
    assertEquals(400, wrongVerifier.statusCode(), wrongVerifier.asString());
    assertEquals("invalid_grant", wrongVerifier.jsonPath().getString("error"));
    assertReadableByTheApp(wrongVerifier);
    assertFalse(browser.signedIn());
    // ...and the failed attempt burnt it.
    Response reused = fetchCookie(browser, minted, pkce, ORIGIN);
    assertEquals(400, reused.statusCode(), reused.asString());
    assertEquals("invalid_grant", reused.jsonPath().getString("error"));
    assertReadableByTheApp(reused);
    assertFalse(browser.signedIn());

    // A used code after a success.
    Pkce second = Pkce.s256();
    JsonPath again = mint(CLIENT, ivan, second, ivan.key()).jsonPath();
    assertEquals(200, fetchCookie(browser, again, second, ORIGIN).statusCode());
    Response replay = fetchCookie(new Browser(), again, second, ORIGIN);
    assertEquals("invalid_grant", replay.jsonPath().getString("error"), replay.asString());
    assertReadableByTheApp(replay);

    // Only the exact fallback redirect URI, and request_uri only in the navigation form.
    Map<String, String> otherUri =
        params("client_id", CLIENT, "sso_code", "x", "code_verifier", pkce.verifier(), "redirect_uri", ORIGIN + "/other.html", "response_mode", "json");
    Response r = credentialedPost(new Browser(), cookieUrl(), otherUri, ORIGIN);
    assertEquals(400, r.statusCode(), r.asString());
    assertEquals("invalid_request", r.jsonPath().getString("error"));
    assertNull(r.header("Location"));

    // A client with the setting off: refused, and the app can read why.
    Map<String, String> off = params("client_id", CLIENT_OFF, "sso_code", "x", "code_verifier", pkce.verifier(), "redirect_uri", CALLBACK, "response_mode", "json");
    Response offAnswer = credentialedPost(new Browser(), cookieUrl(), off, ORIGIN);
    assertEquals(403, offAnswer.statusCode(), offAnswer.asString());
    assertEquals("unauthorized_client", offAnswer.jsonPath().getString("error"));
  }

  @Test
  void theStatusCheckAnswersOnlyTheAppsOriginAndOnlyForItsOwnSession() {
    Session hana = login(CLIENT, HANA, "hana-password");
    Session ivan = login(CLIENT, IVAN, "ivan-password");
    Pkce pkce = Pkce.s256();
    Browser browser = new Browser();
    assertEquals(200, fetchCookie(browser, mint(CLIENT, ivan, pkce, ivan.key()).jsonPath(), pkce, ORIGIN).statusCode());
    assertTrue(status(browser, ivan.sid(), ORIGIN).jsonPath().getBoolean("active"));

    // The browser carries ivan's cookie: for hana's session the answer is false, and nothing names ivan.
    Response another = status(browser, hana.sid(), ORIGIN);
    assertEquals(200, another.statusCode(), another.asString());
    assertEquals(Map.of("active", false), another.jsonPath().getMap("$"));
    assertFalse(another.asString().contains(ivan.sid()) || another.asString().contains(IVAN));

    // Another origin, or none: refused before the cookie is read, with no CORS headers.
    for (String origin : new String[] {WebClientIT.OTHER_ORIGIN, "null", null}) {
      Response r = status(browser, ivan.sid(), origin);
      assertEquals(403, r.statusCode(), "Origin " + origin + ": " + r.asString());
      assertEquals("access_denied", r.jsonPath().getString("error"));
      assertNull(r.header("Access-Control-Allow-Origin"), "Origin " + origin);
    }
    // A client with the setting off has no status check.
    Response off = credentialedPost(browser, statusUrl(), params("client_id", CLIENT_OFF, "sid", ivan.sid()), ORIGIN);
    assertEquals(403, off.statusCode(), off.asString());
    assertEquals("unauthorized_client", off.jsonPath().getString("error"));
    assertNull(off.header("Access-Control-Allow-Origin"));

    // A credentialed preflight is allowed for the app's exact origin only.
    Response preflight = given().header("Origin", ORIGIN).header("Access-Control-Request-Method", "POST").options(statusUrl()).andReturn();
    assertEquals(ORIGIN, preflight.header("Access-Control-Allow-Origin"));
    assertEquals("true", preflight.header("Access-Control-Allow-Credentials"));
    Response foreign = given().header("Origin", WebClientIT.OTHER_ORIGIN).header("Access-Control-Request-Method", "POST").options(cookieUrl()).andReturn();
    assertNull(foreign.header("Access-Control-Allow-Origin"));
    assertNull(foreign.header("Access-Control-Allow-Credentials"));

    // Once the session ends, the cookie no longer counts.
    assertEquals(204, post(logoutUrl(), params("client_id", CLIENT, "auth_session", ivan.authSession()), ivan.key()).statusCode());
    assertFalse(status(browser, ivan.sid(), ORIGIN).jsonPath().getBoolean("active"));
  }
}
