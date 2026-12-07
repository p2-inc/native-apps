package io.phasetwo.keycloak.nativeauth.demo;

import static io.restassured.RestAssured.given;

import io.restassured.response.Response;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

/**
 * Starts {@code quay.io/keycloak/keycloak:<keycloak.image>} once per JVM with the provider JARs from
 * {@code demo/target/providers} and the demo realm import, and exposes small HTTP helpers.
 */
final class KeycloakContainerSupport {

  static final String REALM = "demo";
  static final String ADMIN = "admin";
  static final String ADMIN_PASSWORD = "admin";

  private static GenericContainer<?> container;
  private static GenericContainer<?> mailpit;
  private static SmsSink smsSink;
  private static ApnsSink apnsSink;
  private static FcmSink fcmSink;
  private static String baseUrl;
  private static String mailpitUrl;
  private static String managementUrl;

  /** Image of the SMTP sink the realm's {@code smtpServer} points at (host {@code mailpit}). */
  static final String MAILPIT_IMAGE = "axllent/mailpit:v1.27";

  private KeycloakContainerSupport() {}

  /**
   * Realm-export fields newer than the image's Keycloak version, which its importer rejects: the
   * export is written for the newest supported version (README "Keycloak versions").
   */
  static final Map<String, String> FIELDS_SINCE = Map.of("webAuthnPolicyPasswordlessResidentKey", "26.8");

  /** The export as is, or a copy without the fields the image's version does not know. */
  static File realmExportFor(String image, File export) {
    String version = image.substring(image.lastIndexOf(':') + 1);
    try {
      ObjectNode realm = (ObjectNode) new ObjectMapper().readTree(export);
      boolean changed = false;
      for (Map.Entry<String, String> field : FIELDS_SINCE.entrySet()) {
        if (olderThan(version, field.getValue()) && realm.remove(field.getKey()) != null) changed = true;
      }
      if (!changed) return export;
      File copy = File.createTempFile("demo-realm-" + version + "-", ".json");
      copy.deleteOnExit();
      new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(copy, realm);
      return copy;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** {@code 26.4.5} vs {@code 26.8}: numeric comparison of the dotted parts; non-numeric tags are newest. */
  static boolean olderThan(String version, String since) {
    String[] v = version.split("[.-]");
    String[] s = since.split("\\.");
    for (int i = 0; i < s.length; i++) {
      int a;
      try {
        a = i < v.length ? Integer.parseInt(v[i]) : 0;
      } catch (NumberFormatException e) {
        return false;
      }
      int b = Integer.parseInt(s[i]);
      if (a != b) return a < b;
    }
    return false;
  }

  static synchronized String baseUrl() {
    if (container == null) {
      String image = System.getProperty("keycloak.image", "quay.io/keycloak/keycloak:26.8.1");
      File providers = new File(System.getProperty("providers.dir", "target/providers"));
      File realmExport = realmExportFor(image, new File(System.getProperty("realm.export", "realm-export/demo-realm.json")));
      File[] jars = providers.listFiles((dir, name) -> name.endsWith(".jar"));
      if (jars == null || jars.length == 0) {
        throw new IllegalStateException(
            "No provider JARs in " + providers.getAbsolutePath() + "; run 'mvn package' first");
      }
      Network network = Network.newNetwork();
      GenericContainer<?> mp =
          new GenericContainer<>(MAILPIT_IMAGE)
              .withNetwork(network)
              .withNetworkAliases("mailpit")
              .withExposedPorts(8025)
              .waitingFor(Wait.forHttp("/readyz").forPort(8025).forStatusCode(200).withStartupTimeout(Duration.ofMinutes(2)));
      mp.start();
      mailpit = mp;
      mailpitUrl = "http://" + mp.getHost() + ":" + mp.getMappedPort(8025);
      Runtime.getRuntime().addShutdownHook(new Thread(mp::stop));

      // Host-side sink for the sms-webhook sender (SmsOtpIT): the container reaches it through
      // Testcontainers' host.testcontainers.internal alias.
      SmsSink sink = SmsSink.start();
      smsSink = sink;
      ApnsSink apns = ApnsSink.start();
      apnsSink = apns;
      FcmSink fcm = FcmSink.start();
      fcmSink = fcm;
      org.testcontainers.Testcontainers.exposeHostPorts(sink.port(), apns.port(), fcm.port());

      GenericContainer<?> kc =
          new GenericContainer<>(image)
              .withNetwork(network)
              .withCommand("start-dev", "--import-realm")
              .withEnv("KC_SPI_NATIVE_OTP_SENDER__SMS_WEBHOOK__URL", "http://host.testcontainers.internal:" + sink.port() + "/sms")
              .withEnv("KC_SPI_NATIVE_OTP_SENDER__SMS_WEBHOOK__TOKEN", SmsSink.TOKEN)
              // The APNs sender (spec/14 D10) talks to the in-JVM sink; the key is a test key pair.
              .withEnv("KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__URL", "http://host.testcontainers.internal:" + apns.port())
              .withEnv("KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__TEAM_ID", ApnsSink.TEAM_ID)
              .withEnv("KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__KEY_ID", ApnsSink.KEY_ID)
              .withEnv("KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__KEY", apns.providerKeyPem())
              .withEnv("KC_SPI_PUSH_NOTIFICATION_SENDER__APNS__TOPIC", ApnsSink.TOPIC)
              // ba-itsys' fcm sender (spec/17 §6 A3): the send URL and the service account's token_uri
              // both point at the in-JVM sink; the service-account file carries a test RSA key.
              .withEnv("KC_SPI_PUSH_NOTIFICATION_SENDER__FCM__GOOGLE_FCM_URL", fcm.sendUrl())
              .withEnv("GOOGLE_APPLICATION_CREDENTIALS", FcmSink.CREDENTIALS_PATH)
              .withCopyFileToContainer(MountableFile.forHostPath(fcm.serviceAccountFile().getAbsolutePath(), 0644), FcmSink.CREDENTIALS_PATH)
              .withEnv("KC_LOG_LEVEL", "info,io.phasetwo.keycloak.nativeauth:debug,de.arbeitsagentur.keycloak.push:debug")
              .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", ADMIN)
              .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASSWORD)
              .withEnv("KC_HTTP_ENABLED", "true")
              // Metrics on the management port (9000): CaptchaIT reads keycloak-bot-protection's verdict counter.
              .withEnv("KC_METRICS_ENABLED", "true")
              .withEnv("KC_HOSTNAME_STRICT", "false")
              // Explicit 0644: docker cp keeps host modes, and a restrictive umask would make the files
              // unreadable for the container's keycloak user (uid 1000).
              .withCopyFileToContainer(
                  MountableFile.forHostPath(realmExport.getAbsolutePath(), 0644),
                  "/opt/keycloak/data/import/demo-realm.json")
              .withExposedPorts(8080, 9000)
              .waitingFor(
                  Wait.forHttp("/realms/" + REALM + "/.well-known/openid-configuration")
                      .forPort(8080)
                      .forStatusCode(200)
                      .withStartupTimeout(Duration.ofMinutes(5)));
      for (File jar : jars) {
        kc.withCopyFileToContainer(
            MountableFile.forHostPath(jar.getAbsolutePath(), 0644),
            "/opt/keycloak/providers/" + jar.getName());
      }
      StringBuilder startupLog = new StringBuilder();
      kc.withLogConsumer(frame -> startupLog.append(frame.getUtf8String()));
      try {
        kc.start();
      } catch (RuntimeException e) {
        System.err.println("---- Keycloak container log (last 8000 chars) ----");
        String log = startupLog.toString();
        System.err.println(log.substring(Math.max(0, log.length() - 8000)));
        throw e;
      }
      container = kc;
      baseUrl = "http://" + kc.getHost() + ":" + kc.getMappedPort(8080);
      managementUrl = "http://" + kc.getHost() + ":" + kc.getMappedPort(9000);
      Runtime.getRuntime().addShutdownHook(new Thread(kc::stop));
      TranscriptRecorder.install();
    }
    return baseUrl;
  }

  /** The fake APNs the {@code apns} sender posts to (started with the container). */
  static ApnsSink apnsSink() {
    baseUrl();
    return apnsSink;
  }

  /** The fake FCM the {@code fcm} sender posts to (started with the container). */
  static FcmSink fcmSink() {
    baseUrl();
    return fcmSink;
  }

  /** The host-side webhook the {@code sms-webhook} sender posts to (started with the container). */
  static SmsSink smsSink() {
    baseUrl();
    return smsSink;
  }

  /** Base URL of the mailpit HTTP API ({@code /api/v1/messages}) for the email OTP tests. */
  static String mailpitUrl() {
    baseUrl();
    return mailpitUrl;
  }

  /**
   * Sum of the Prometheus samples of {@code name} whose labels include every given {@code label="value"}
   * pair, from the management port's {@code /metrics} (not recorded).
   */
  static double metric(String name, String... labels) {
    baseUrl();
    String body = given().get(managementUrl + "/metrics").then().statusCode(200).extract().asString();
    double sum = 0;
    for (String line : body.split("\n")) {
      if (!line.startsWith(name + "{") && !line.startsWith(name + " ")) continue;
      boolean match = true;
      for (int i = 0; i < labels.length; i += 2) {
        if (!line.contains(labels[i] + "=\"" + labels[i + 1] + "\"")) match = false;
      }
      if (match) sum += Double.parseDouble(line.substring(line.lastIndexOf(' ') + 1));
    }
    return sum;
  }

  static String realmUrl() {
    return baseUrl() + "/realms/" + REALM;
  }

  static String logs() {
    return container == null ? "" : container.getLogs();
  }

  /** {@code POST /native-auth/challenge} with form parameters. */
  static Response challenge(Map<String, String> params) {
    return given()
        .accept("application/json")
        .contentType("application/x-www-form-urlencoded; charset=UTF-8")
        .formParams(params)
        .post(realmUrl() + "/native-auth/challenge")
        .andReturn();
  }

  static Map<String, String> params(String... kv) {
    Map<String, String> m = new LinkedHashMap<>();
    for (int i = 0; i < kv.length; i += 2) {
      m.put(kv[i], kv[i + 1]);
    }
    return m;
  }

  static String adminToken() {
    return given()
        .formParam("grant_type", "password")
        .formParam("client_id", "admin-cli")
        .formParam("username", ADMIN)
        .formParam("password", ADMIN_PASSWORD)
        .post(baseUrl() + "/realms/master/protocol/openid-connect/token")
        .then()
        .statusCode(200)
        .extract()
        .path("access_token");
  }

  static String adminRealmUrl() {
    return baseUrl() + "/admin/realms/" + REALM;
  }
}
