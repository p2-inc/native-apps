package io.phasetwo.keycloak.nativeauth.demo;

import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.baseUrl;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.response.Response;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * The magic link on the native profile (spec/03 §4.21): {@code native-magic-link} from {@code
 * native-auth-magic-link} on top of keycloak-magic-link's continuation link, on the {@code
 * native-magic-link} flow (username, then password or magic link; client {@code
 * demo-native-magic-link}, poll interval 2 s, resend cooldown 5 s). The link arrives in mailpit;
 * opening it (as a browser on another device would) approves the waiting login.
 */
@ExtendWith(TranscriptRecorder.class)
class MagicLinkIT {

  static final String CLIENT = "demo-native-magic-link";

  @BeforeAll
  static void startContainer() {
    baseUrl();
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> params(Response r) {
    return (Map<String, Object>) descriptor(r, "magic_link").get("params");
  }

  /** Username, then the set [password, magic_link]. */
  static Response identify(Pkce pkce, String username) {
    Response r = start(CLIENT, pkce);
    assertChallenge(r, "username");
    r = answer(r, "username", "username", username);
    assertChallenge(r, "password", "magic_link");
    return r;
  }

  @Test
  void metadataAdvertisesMagicLink() {
    given().get(realmUrl() + "/native-auth/metadata").then().statusCode(200)
        .body("challenge_types_supported", hasItem("magic_link"));
  }

  @Test
  void bobSignsInWithTheEmailedLink() {
    Mailpit.clear();
    Pkce pkce = Pkce.s256();
    Response r = identify(pkce, "bob");
    Map<String, Object> offered = params(r);
    assertEquals(false, offered.get("sent"), "not sent before the user picks it: " + offered);
    assertEquals("b***@example.com", offered.get("email_masked"));
    assertEquals(2, offered.get("poll_interval"));
    assertEquals(0, Mailpit.count());

    Response sent = answer(r, "magic_link", "action", "resend");
    assertChallenge(sent, "password", "magic_link");
    Map<String, Object> p = params(sent);
    assertEquals(true, p.get("sent"), p.toString());
    assertEquals("pending", p.get("status"));
    assertNotNull(p.get("expires_at"));
    assertNotNull(p.get("resend_allowed_at"));

    Response waiting = answer(sent, "magic_link", "action", "poll");
    assertChallenge(waiting, "password", "magic_link");
    assertEquals("pending", params(waiting).get("status"));

    // The link is opened in a browser (here or on another device): keycloak-magic-link's confirmation page.
    String link = Mailpit.latestActionTokenLink("bob@example.com");
    Response page = given().redirects().follow(true).get(link);
    assertEquals(200, page.statusCode(), page.asString());

    Response ok = answer(waiting, "magic_link", "action", "poll");
    assertEquals(200, ok.statusCode(), ok.asString());
    Response tokens = exchange(CLIENT, ok.jsonPath().getString("authorization_code"), pkce, null);
    assertEquals(200, tokens.statusCode(), tokens.asString());
    assertEquals("bob", claims(tokens.jsonPath().getString("access_token")).getString("preferred_username"));
  }

  @Test
  void anotherLinkWaitsForTheCooldown() {
    Mailpit.clear();
    Response r = identify(Pkce.s256(), "bob");
    Response sent = answer(r, "magic_link", "action", "resend");
    assertEquals(true, params(sent).get("sent"));
    Response again = answer(sent, "magic_link", "action", "resend");
    assertChallenge(again, "password", "magic_link");
    assertEquals("resend_too_soon", errorCode(again, "magic_link"));
    assertEquals(1, Mailpit.count());
  }

  @Test
  void pollingBeforeALinkWasSentIsExpired() {
    Response r = identify(Pkce.s256(), "bob");
    Response poll = answer(r, "magic_link", "action", "poll");
    assertChallenge(poll, "password", "magic_link");
    assertEquals("expired", errorCode(poll, "magic_link"));
  }

  @Test
  void theLinkWorksOnlyOnce() {
    Mailpit.clear();
    Pkce pkce = Pkce.s256();
    Response sent = answer(identify(pkce, "bob"), "magic_link", "action", "resend");
    String link = Mailpit.latestActionTokenLink("bob@example.com");
    assertEquals(200, given().get(link).statusCode());
    Response ok = answer(sent, "magic_link", "action", "poll");
    assertEquals(200, ok.statusCode(), ok.asString());
    Response reused = given().get(link);
    assertTrue(reused.statusCode() >= 400 || !reused.asString().contains("confirmed"), "a used link must not confirm again: " + reused.statusCode());
  }
}
