package io.phasetwo.keycloak.nativeauth.demo;

import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminRealmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminToken;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.baseUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.challenge;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.params;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.realmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.answer;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.assertChallenge;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.claims;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.descriptor;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.errorCode;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.exchange;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import io.restassured.response.Response;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * Organization selection on the native profile (spec/03 §4.20): {@code native-select-org} from {@code
 * native-auth-orgs} on top of keycloak-orgs, on the {@code native-org} flow (username, password, then
 * the organization; client {@code demo-native-org}, whose tokens carry keycloak-orgs' {@code
 * active_organization} claim). The test creates the organizations Acme and Globex and three users:
 * olga (both), omar (Acme only) and otto (none). Also records keycloak-orgs' user endpoints for the web
 * SDK's organization switcher.
 */
@ExtendWith(TranscriptRecorder.class)
class OrganizationIT {

  static final String CLIENT = "demo-native-org";
  static final String PASSWORD = "org-password";

  static String acme;
  static String globex;

  @BeforeAll
  static void createOrganizationsAndUsers() {
    // keycloak-orgs 0.201 (keycloak-orgs.version) calls Keycloak APIs that 26.4 lacks (creating an
    // organization fails with NoSuchMethodError on Cors.checkAllowedOrigins), so the 26.4 leg of the CI
    // matrix skips this class. native-auth-orgs itself has no such dependency.
    String image = System.getProperty("keycloak.image", "quay.io/keycloak/keycloak:26.8.1");
    Assumptions.assumeFalse(
        KeycloakContainerSupport.olderThan(image.substring(image.lastIndexOf(':') + 1), "26.6"),
        "keycloak-orgs 0.201 needs Keycloak 26.6 or later");
    baseUrl();
    acme = createOrganization("acme", "Acme Inc.");
    globex = createOrganization("globex", "Globex Corporation");
    createUser("olga", "Olga");
    createUser("omar", "Omar");
    createUser("otto", "Otto");
    addMember(acme, "olga");
    addMember(globex, "olga");
    addMember(acme, "omar");
  }

  @AfterAll
  static void cleanUp() {
    if (acme == null) return; // setup was skipped (Keycloak older than 26.6), so nothing to remove
    for (String user : List.of("olga", "omar", "otto")) {
      given().auth().oauth2(adminToken()).delete(adminRealmUrl() + "/users/" + Admin.userId(user)).then().statusCode(204);
    }
    for (String org : List.of(acme, globex)) {
      given().auth().oauth2(adminToken()).delete(orgsUrl() + "/" + org).then().statusCode(204);
    }
  }

  static String orgsUrl() {
    return realmUrl() + "/orgs";
  }

  static String createOrganization(String name, String displayName) {
    Response r =
        given().auth().oauth2(adminToken()).contentType("application/json")
            .body(Map.of("name", name, "displayName", displayName))
            .post(orgsUrl());
    assertEquals(201, r.statusCode(), r.asString());
    String location = r.getHeader("Location");
    return location.substring(location.lastIndexOf('/') + 1);
  }

  static void createUser(String username, String firstName) {
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("username", username);
    user.put("email", username + "@example.com");
    user.put("firstName", firstName);
    user.put("lastName", "Example");
    user.put("enabled", true);
    user.put("emailVerified", true);
    user.put("credentials", List.of(Map.of("type", "password", "value", PASSWORD, "temporary", false)));
    given().auth().oauth2(adminToken()).contentType("application/json").body(user)
        .post(adminRealmUrl() + "/users").then().statusCode(201);
  }

  static void addMember(String org, String username) {
    given().auth().oauth2(adminToken()).put(orgsUrl() + "/" + org + "/members/" + Admin.userId(username)).then().statusCode(201);
  }

  /** Starts a login with extra initial parameters (prompt, account_hint) and answers username and password. */
  static Response signIn(Pkce pkce, String username, String... extra) {
    Map<String, String> p =
        params(
            "client_id", CLIENT,
            "response_type", "code",
            "scope", "openid profile",
            "code_challenge", pkce.challenge(),
            "code_challenge_method", "S256",
            "device_name", "OrganizationIT");
    for (int i = 0; i < extra.length; i += 2) p.put(extra[i], extra[i + 1]);
    Response r = challenge(p);
    assertChallenge(r, "username");
    r = answer(r, "username", "username", username);
    return answer(r, "password", "password", PASSWORD);
  }

  /** The token's {@code active_organization} claim, as {@code id}/{@code name} paths. */
  static Map<String, Object> activeOrganization(Response code, Pkce pkce) {
    assertEquals(200, code.statusCode(), code.asString());
    Response tokens = exchange(CLIENT, code.jsonPath().getString("authorization_code"), pkce, null);
    assertEquals(200, tokens.statusCode(), tokens.asString());
    Map<String, Object> active = claims(tokens.jsonPath().getString("access_token")).getMap("active_organization");
    assertNotNull(active, "no active_organization claim");
    return active;
  }

  @SuppressWarnings("unchecked")
  static List<Map<String, Object>> organizations(Response r) {
    return (List<Map<String, Object>>) ((Map<String, Object>) descriptor(r, "organization_select").get("params")).get("organizations");
  }

  @Test
  void metadataAdvertisesOrganizationSelect() {
    given().get(realmUrl() + "/native-auth/metadata").then().statusCode(200)
        .body("challenge_types_supported", hasItem("organization_select"));
  }

  @Test
  void olgaPicksAnOrganization() {
    Pkce pkce = Pkce.s256();
    Response r = signIn(pkce, "olga", "prompt", "select_account");
    assertChallenge(r, "organization_select");
    assertEquals(true, descriptor(r, "organization_select").get("required"));
    List<Map<String, Object>> orgs = organizations(r);
    assertEquals(2, orgs.size(), orgs.toString());
    assertEquals(
        Map.of(acme, "Acme Inc.", globex, "Globex Corporation"),
        Map.of((String) orgs.get(0).get("id"), orgs.get(0).get("display_name"), (String) orgs.get(1).get("id"), orgs.get(1).get("display_name")));

    Response missing = answer(r, "organization_select", "organization_id", "");
    assertChallenge(missing, "organization_select");
    assertEquals("missing_credential", errorCode(missing, "organization_select"));

    Response stranger = answer(missing, "organization_select", "organization_id", "not-an-organization");
    assertChallenge(stranger, "organization_select");
    assertEquals("invalid_organization", errorCode(stranger, "organization_select"));

    Response ok = answer(stranger, "organization_select", "organization_id", globex);
    Map<String, Object> active = activeOrganization(ok, pkce);
    assertEquals(globex, active.get("id"));
    assertEquals("globex", active.get("name"));
  }

  @Test
  void olgaSignsInToTheHintedOrganizationWithoutBeingAsked() {
    Pkce pkce = Pkce.s256();
    Response ok = signIn(pkce, "olga", "account_hint", acme);
    assertEquals("acme", activeOrganization(ok, pkce).get("name"));
  }

  @Test
  void aHintOutsideTheUsersOrganizationsEndsTheLogin() {
    Response denied = signIn(Pkce.s256(), "omar", "account_hint", globex);
    assertEquals(403, denied.statusCode(), denied.asString());
    assertEquals("access_denied", denied.jsonPath().getString("error"));
    assertEquals("account_hint does not name one of the user's organizations", denied.jsonPath().getString("error_description"));
  }

  @Test
  void withoutPromptOrHintTheActiveOrganizationStays() {
    Pkce first = Pkce.s256();
    assertEquals("globex", activeOrganization(signIn(first, "olga", "account_hint", globex), first).get("name"));
    Pkce pkce = Pkce.s256();
    Response ok = signIn(pkce, "olga");
    assertEquals("globex", activeOrganization(ok, pkce).get("name"));
  }

  @Test
  void omarHasOneOrganizationAndIsNotAsked() {
    Pkce pkce = Pkce.s256();
    Response ok = signIn(pkce, "omar", "prompt", "select_account");
    assertEquals("acme", activeOrganization(ok, pkce).get("name"));
  }

  @Test
  void ottoHasNoOrganization() {
    Response denied = signIn(Pkce.s256(), "otto", "prompt", "select_account");
    assertEquals(403, denied.statusCode(), denied.asString());
    assertEquals("access_denied", denied.jsonPath().getString("error"));
    assertEquals("The user is not a member of any organization", denied.jsonPath().getString("error_description"));
  }

  /**
   * keycloak-orgs' user endpoints, in the order the web SDK's organization switcher calls them: the
   * list and the active one, the switch, a token refresh (so the claim follows), then the list and
   * the active one again.
   */
  @Test
  void olgaSwitchesHerActiveOrganization() {
    Pkce pkce = Pkce.s256();
    Response code = signIn(pkce, "olga", "account_hint", acme);
    Response tokens = exchange(CLIENT, code.jsonPath().getString("authorization_code"), pkce, null);
    String token = tokens.jsonPath().getString("access_token");
    // A map from organization id to {name, displayName, url, roles, attributes}.
    Map<String, Map<String, Object>> mine = given().auth().oauth2(token).get(realmUrl() + "/orgs/me").then().statusCode(200).extract().jsonPath().getMap("$");
    assertEquals(java.util.Set.of(acme, globex), mine.keySet());
    assertEquals("Acme Inc.", mine.get(acme).get("displayName"));
    assertEquals(acme, given().auth().oauth2(token).get(realmUrl() + "/users/active-organization").then().statusCode(200).extract().jsonPath().getString("id"));

    Response switched =
        given().auth().oauth2(token).contentType("application/json").body(Map.of("id", globex))
            .put(realmUrl() + "/users/switch-organization");
    assertEquals(200, switched.statusCode(), switched.asString());

    Response refreshed =
        given().formParam("grant_type", "refresh_token").formParam("client_id", CLIENT)
            .formParam("refresh_token", tokens.jsonPath().getString("refresh_token"))
            .post(realmUrl() + "/protocol/openid-connect/token");
    assertEquals(200, refreshed.statusCode(), refreshed.asString());
    String next = refreshed.jsonPath().getString("access_token");
    assertEquals("globex", claims(next).getMap("active_organization").get("name"));

    given().auth().oauth2(next).get(realmUrl() + "/orgs/me").then().statusCode(200);
    assertEquals(globex, given().auth().oauth2(next).get(realmUrl() + "/users/active-organization").then().statusCode(200).extract().jsonPath().getString("id"));
  }
}
