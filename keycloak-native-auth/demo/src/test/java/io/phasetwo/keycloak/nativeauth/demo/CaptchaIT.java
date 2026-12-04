package io.phasetwo.keycloak.nativeauth.demo;

import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminRealmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminToken;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.baseUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.metric;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.realmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.answer;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.assertChallenge;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.claims;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.descriptor;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.errorCode;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.exchange;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.start;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.response.Response;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * The captcha on the native profile (spec/03 §4.22): {@code native-captcha} from {@code
 * native-auth-captcha} on top of keycloak-bot-protection's ALTCHA verifier, on the {@code
 * native-captcha} flow (captcha, then username and password; client {@code demo-native-captcha}).
 * The demo realm's bot-protection vendor is {@code altcha} with {@code max-number} 1000, and the
 * execution allows 3 puzzles per flow. The test creates the user cora.
 *
 * <p>Payloads are built exactly as the web SDK builds them ({@code btoa(JSON.stringify({algorithm,
 * challenge, number, salt, signature}))}), so the SDK replays match the recorded form fields.
 */
@ExtendWith(TranscriptRecorder.class)
class CaptchaIT {

  static final String CLIENT = "demo-native-captcha";
  static final String FLOW = "native-captcha";
  static final String USER = "cora";
  static final String PASSWORD = "captcha-password";

  @BeforeAll
  static void createUser() {
    baseUrl();
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("username", USER);
    user.put("email", USER + "@example.com");
    user.put("firstName", "Cora");
    user.put("lastName", "Example");
    user.put("enabled", true);
    user.put("emailVerified", true);
    user.put("credentials", List.of(Map.of("type", "password", "value", PASSWORD, "temporary", false)));
    given().auth().oauth2(adminToken()).contentType("application/json").body(user)
        .post(adminRealmUrl() + "/users").then().statusCode(201);
  }

  @AfterAll
  static void deleteUser() {
    given().auth().oauth2(adminToken()).delete(adminRealmUrl() + "/users/" + Admin.userId(USER)).then().statusCode(204);
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> params(Response r) {
    return (Map<String, Object>) descriptor(r, "captcha").get("params");
  }

  /** Finds the secret number by brute force, as the SDKs do. */
  static int solve(Map<String, Object> p) {
    String algorithm = (String) p.get("algorithm");
    String salt = (String) p.get("salt");
    String challenge = (String) p.get("challenge");
    int max = ((Number) p.get("maxnumber")).intValue();
    try {
      MessageDigest digest = MessageDigest.getInstance(algorithm);
      for (int n = 0; n <= max; n++) {
        String hash = HexFormat.of().formatHex(digest.digest((salt + n).getBytes(StandardCharsets.UTF_8)));
        if (hash.equals(challenge)) return n;
      }
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
    throw new AssertionError("no solution for " + p);
  }

  /** ALTCHA's payload: base64 of the JSON the SDKs produce (same key order, no spaces). */
  static String payload(Map<String, Object> p, int number, String salt) {
    String json =
        "{\"algorithm\":\"" + p.get("algorithm") + "\",\"challenge\":\"" + p.get("challenge") + "\",\"number\":" + number
            + ",\"salt\":\"" + salt + "\",\"signature\":\"" + p.get("signature") + "\"}";
    return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  static String solved(Response r) {
    Map<String, Object> p = params(r);
    return payload(p, solve(p), (String) p.get("salt"));
  }

  static Response startCaptcha() {
    Response r = start(CLIENT, Pkce.s256());
    assertChallenge(r, "captcha");
    return r;
  }

  @Test
  void metadataAdvertisesCaptcha() {
    given().get(realmUrl() + "/native-auth/metadata").then().statusCode(200)
        .body("challenge_types_supported", hasItem("captcha"));
  }

  @Test
  void coraSolvesThePuzzleAndSignsIn() {
    Pkce pkce = Pkce.s256();
    Response r = start(CLIENT, pkce);
    assertChallenge(r, "captcha");
    Map<String, Object> d = descriptor(r, "captcha");
    assertEquals(true, d.get("required"));
    Map<String, Object> p = params(r);
    assertEquals("altcha", p.get("vendor"));
    assertEquals("SHA-512", p.get("algorithm"));
    assertEquals(1000, p.get("maxnumber"));
    assertEquals(128, ((String) p.get("challenge")).length());
    String salt = (String) p.get("salt");
    assertTrue(salt.contains("action=native-login&") && salt.endsWith("&"), salt);
    assertNotNull(p.get("signature"));

    r = answer(r, "captcha", "payload", solved(r));
    assertChallenge(r, "username");
    r = answer(r, "username", "username", USER);
    assertChallenge(r, "password");
    Response ok = answer(r, "password", "password", PASSWORD);
    assertEquals(200, ok.statusCode(), ok.asString());
    Response tokens = exchange(CLIENT, ok.jsonPath().getString("authorization_code"), pkce, null);
    assertEquals(200, tokens.statusCode(), tokens.asString());
    assertEquals(USER, claims(tokens.jsonPath().getString("access_token")).getString("preferred_username"));
  }

  @Test
  void aWrongNumberIsRefusedWithAFreshPuzzle() {
    Response r = startCaptcha();
    Map<String, Object> p = params(r);
    int max = ((Number) p.get("maxnumber")).intValue();
    int wrong = (solve(p) + 1) % (max + 1);
    Response refused = answer(r, "captcha", "payload", payload(p, wrong, (String) p.get("salt")));
    assertChallenge(refused, "captcha");
    assertEquals("invalid_captcha", errorCode(refused, "captcha"));
    assertNotEquals(p.get("challenge"), params(refused).get("challenge"), "a fresh puzzle comes with the error");

    // The fresh puzzle, solved, continues the flow.
    Response next = answer(refused, "captcha", "payload", solved(refused));
    assertChallenge(next, "username");
  }

  @Test
  void aTamperedSaltIsRefused() {
    Response r = startCaptcha();
    Map<String, Object> p = params(r);
    String salt = (String) p.get("salt");
    // Move the expiry: the puzzle, rehashed with the right number, no longer matches its signature.
    String tampered = salt.replaceFirst("expires=(\\d+)", "expires=" + (Long.parseLong(salt.replaceAll(".*expires=(\\d+)&.*", "$1")) - 60));
    assertNotEquals(salt, tampered);
    String challenge = sha((String) p.get("algorithm"), tampered + solve(p));
    Map<String, Object> forged = new LinkedHashMap<>(p);
    forged.put("challenge", challenge);
    Response refused = answer(r, "captcha", "payload", payload(forged, solve(p), tampered));
    assertChallenge(refused, "captcha");
    assertEquals("invalid_captcha", errorCode(refused, "captcha"));
  }

  @Test
  void anEmptyAnswerIsMissing() {
    Response r = startCaptcha();
    Response refused = answer(r, "captcha", "payload", "");
    assertChallenge(refused, "captcha");
    assertEquals("missing_credential", errorCode(refused, "captcha"));
  }

  /**
   * A solution is accepted once. The step stays pending only when a solution checks out but is still
   * refused, here because the execution's action changed between issuing and answering; the same
   * solution is then refused as used, not accepted.
   */
  @Test
  void aSolutionWorksOnlyOnce() {
    Response r = startCaptcha();
    String x = solved(r);
    Response refused;
    setExecutionConfig("bp-action", "native-login-changed");
    try {
      refused = answer(r, "captcha", "payload", x);
    } finally {
      setExecutionConfig("bp-action", "native-login");
    }
    assertChallenge(refused, "captcha");
    assertEquals("invalid_captcha", errorCode(refused, "captcha"));
    Response again = answer(refused, "captcha", "payload", x);
    assertChallenge(again, "captcha");
    assertEquals("invalid_captcha", errorCode(again, "captcha"));
  }

  @Test
  void aSolutionFromAnotherLoginIsRefused() {
    Response first = startCaptcha();
    String x = solved(first);
    Response other = startCaptcha();
    Response refused = answer(other, "captcha", "payload", x);
    assertChallenge(refused, "captcha");
    assertEquals("invalid_captcha", errorCode(refused, "captcha"));
    // Bound to the first login, where it still works: the refusal did not use it up.
    Response next = answer(first, "captcha", "payload", x);
    assertChallenge(next, "username");
  }

  @Test
  void oneLoginGetsThreePuzzles() {
    Response r = startCaptcha();
    r = answer(r, "captcha", "payload", "bm90IGEgc29sdXRpb24=");
    assertEquals("invalid_captcha", errorCode(r, "captcha"));
    r = answer(r, "captcha", "payload", "bm90IGEgc29sdXRpb24=");
    assertEquals("invalid_captcha", errorCode(r, "captcha"));
    Response denied = answer(r, "captcha", "payload", "bm90IGEgc29sdXRpb24=");
    assertEquals(403, denied.statusCode(), denied.asString());
    assertEquals("access_denied", denied.jsonPath().getString("error"));
  }

  @Test
  void monitorModeLetsAFailedPuzzleThroughWithAFlag() {
    double before = metric("keycloak_bot_protection_verdicts_total", "path", "native-login", "verdict", "FLAG", "reason", "INVALID");
    setExecutionConfig("bp-mode", "monitor");
    try {
      Response r = startCaptcha();
      Response next = answer(r, "captcha", "payload", "bm90IGEgc29sdXRpb24=");
      assertChallenge(next, "username");
    } finally {
      setExecutionConfig("bp-mode", "enforce");
    }
    double after = metric("keycloak_bot_protection_verdicts_total", "path", "native-login", "verdict", "FLAG", "reason", "INVALID");
    assertEquals(before + 1, after, 0.0001);
  }

  // ---------------------------------------------------------------------------------------------

  static String sha(String algorithm, String value) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  /** Sets one key of the native-captcha execution's configuration (admin API, not recorded). */
  @SuppressWarnings("unchecked")
  static void setExecutionConfig(String key, String value) {
    String token = adminToken();
    List<Map<String, Object>> executions =
        given().auth().oauth2(token).get(adminRealmUrl() + "/authentication/flows/" + FLOW + "/executions")
            .then().statusCode(200).extract().jsonPath().getList("$");
    String configId = null;
    for (Map<String, Object> e : executions) {
      if ("native-captcha".equals(e.get("providerId"))) configId = (String) e.get("authenticationConfig");
    }
    assertNotNull(configId, "the native-captcha execution has no configuration: " + executions);
    Map<String, Object> config =
        given().auth().oauth2(token).get(adminRealmUrl() + "/authentication/config/" + configId)
            .then().statusCode(200).extract().jsonPath().getMap("$");
    Map<String, Object> values = new LinkedHashMap<>((Map<String, Object>) config.get("config"));
    values.put(key, value);
    config.put("config", values);
    given().auth().oauth2(token).contentType("application/json").body(config)
        .put(adminRealmUrl() + "/authentication/config/" + configId).then().statusCode(204);
  }
}
