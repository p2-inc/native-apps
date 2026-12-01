package io.phasetwo.keycloak.nativeauth.demo;

import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminRealmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.adminToken;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.baseUrl;
import static io.phasetwo.keycloak.nativeauth.demo.KeycloakContainerSupport.realmUrl;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.ALICE_TOTP_SECRET;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.CLIENT;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.exchange;
import static io.phasetwo.keycloak.nativeauth.demo.NativeAuthIT.login;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * The account REST API ({@code /realms/demo/account}) as the web SDK's account widgets call it (spec/22
 * phase 4), recorded for their replay tests: each test makes one widget's calls in its order (load,
 * change, reload). Keycloak's API, not ours: these tests pin the shapes the
 * widgets read on every supported Keycloak version. ada is a copy of alice (password and TOTP) created
 * and deleted here, so the edits touch no other test's user.
 */
@ExtendWith(TranscriptRecorder.class)
class AccountIT {

  static final String ADA = "ada";
  static final String ADA_PASSWORD = "alice-password";

  @BeforeAll
  static void createAda() {
    baseUrl();
    try {
      JsonNode realm = new ObjectMapper().readTree(new File(System.getProperty("realm.export", "realm-export/demo-realm.json")));
      ObjectNode user = null;
      for (JsonNode u : realm.get("users")) {
        if ("alice".equals(u.get("username").asText())) user = ((ObjectNode) u).deepCopy();
      }
      if (user == null) throw new AssertionError("no alice in the realm export");
      user.remove("id");
      user.put("username", ADA);
      user.put("email", "ada@example.com");
      user.put("firstName", "Ada");
      user.put("lastName", "Example");
      given().auth().oauth2(adminToken()).contentType("application/json").body(user.toString())
          .post(adminRealmUrl() + "/users").then().statusCode(201);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @AfterAll
  static void deleteAda() {
    given().auth().oauth2(adminToken()).delete(adminRealmUrl() + "/users/" + Admin.userId(ADA)).then().statusCode(204);
  }

  /** ada signs in (username, password, TOTP) and gets tokens; returns the token response. */
  static JsonPath signIn() {
    Pkce pkce = Pkce.s256();
    Response r = login(CLIENT, pkce, ADA, ADA_PASSWORD, ALICE_TOTP_SECRET);
    assertEquals(200, r.statusCode(), r.asString());
    Response tokens = exchange(CLIENT, r.jsonPath().getString("authorization_code"), pkce, null);
    assertEquals(200, tokens.statusCode(), tokens.asString());
    return tokens.jsonPath();
  }

  static String account(String path) {
    return realmUrl() + "/account" + path;
  }

  @Test
  void adaReadsHerProfileAndSavesIt() {
    String token = signIn().getString("access_token");
    JsonPath profile =
        given().auth().oauth2(token).accept("application/json").get(account("/?userProfileMetadata=true"))
            .then().statusCode(200).extract().jsonPath();
    assertEquals("ada@example.com", profile.getString("email"));
    List<String> names = profile.getList("userProfileMetadata.attributes.name");
    assertTrue(names.containsAll(List.of("username", "email", "firstName", "lastName")), "attributes: " + names);

    // A malformed email is refused with the field it concerns.
    Response refused =
        given().auth().oauth2(token).contentType("application/json").accept("application/json")
            .body(Map.of("username", ADA, "email", "not-an-email", "firstName", "Ada", "lastName", "Example"))
            .post(account("/"));
    assertEquals(400, refused.statusCode(), refused.asString());
    assertTrue(refused.asString().contains("email"), refused.asString());

    given().auth().oauth2(token).contentType("application/json").accept("application/json")
        .body(Map.of("username", ADA, "email", "ada@example.com", "firstName", "Adeline", "lastName", "Example"))
        .post(account("/")).then().statusCode(204);
    assertEquals("Adeline", given().auth().oauth2(token).accept("application/json").get(account("/?userProfileMetadata=true"))
        .then().statusCode(200).extract().jsonPath().getString("firstName"));
  }

  @Test
  void adaRenamesAndRemovesHerAuthenticatorApp() {
    String token = signIn().getString("access_token");
    JsonPath types =
        given().auth().oauth2(token).accept("application/json").get(account("/credentials"))
            .then().statusCode(200).extract().jsonPath();
    List<String> typeNames = types.getList("type");
    assertTrue(typeNames.containsAll(List.of("password", "otp")), "types: " + typeNames);
    String otpId = types.getString("find { it.type == 'otp' }.userCredentialMetadatas[0].credential.id");
    assertNotNull(otpId, types.prettify());

    given().auth().oauth2(token).contentType("application/json").accept("application/json").body("\"Work phone\"")
        .put(account("/credentials/" + otpId + "/label")).then().statusCode(204);
    JsonPath renamed =
        given().auth().oauth2(token).accept("application/json").get(account("/credentials"))
            .then().statusCode(200).extract().jsonPath();
    assertEquals("Work phone", renamed.getString("find { it.type == 'otp' }.userCredentialMetadatas[0].credential.userLabel"));
    given().auth().oauth2(token).accept("application/json").delete(account("/credentials/" + otpId)).then().statusCode(204);

    JsonPath after =
        given().auth().oauth2(token).accept("application/json").get(account("/credentials"))
            .then().statusCode(200).extract().jsonPath();
    assertEquals(List.of(), after.getList("find { it.type == 'otp' }.userCredentialMetadatas"));
  }

  @Test
  void adaSeesHerDevicesAndSignsOutTheOtherSession() {
    // Re-add the TOTP the previous test may have removed, so ada can sign in in any test order.
    restoreTotp();
    String first = sid(signIn().getString("access_token"));
    String second = sid(signIn().getString("access_token"));
    String token = signIn().getString("access_token");
    String current = sid(token);

    List<String> sessionIds = devices(token);
    assertTrue(sessionIds.containsAll(List.of(first, second, current)), "sessions: " + sessionIds);

    // One other session, then every other one.
    given().auth().oauth2(token).accept("application/json").delete(account("/sessions/" + first)).then().statusCode(204);
    assertFalse(devices(token).contains(first));
    given().auth().oauth2(token).accept("application/json").delete(account("/sessions?current=false")).then().statusCode(204);
    assertEquals(List.of(current), devices(token));
  }

  static List<String> devices(String token) {
    return given().auth().oauth2(token).accept("application/json").get(account("/sessions/devices"))
        .then().statusCode(200).extract().jsonPath().getList("sessions.flatten().id");
  }

  /** ada's TOTP as alice's realm entry has it, if removed. */
  static void restoreTotp() {
    String id = Admin.userId(ADA);
    List<Map<String, Object>> credentials =
        given().auth().oauth2(adminToken()).get(adminRealmUrl() + "/users/" + id + "/credentials")
            .then().statusCode(200).extract().jsonPath().getList("$");
    if (credentials.stream().anyMatch(c -> "otp".equals(c.get("type")))) return;
    deleteAda();
    createAda();
  }

  static String sid(String accessToken) {
    String payload = new String(Base64.getUrlDecoder().decode(accessToken.split("\\.")[1]));
    try {
      return new ObjectMapper().readTree(payload).get("sid").asText();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
