package io.phasetwo.keycloak.nativeauth.otp;

import io.phasetwo.keycloak.nativeauth.core.json.NativeAuthJson;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * One-time codes kept salted-and-hashed in an auth note, shared by {@code native-otp} (spec/03
 * §4.6) and {@code native-verify-email} (§4.13): generate, deliver through a {@link
 * NativeOtpSender}, store, verify, count attempts.
 */
public final class OtpCodes {

  private OtpCodes() {}

  /** Serialized into the auth note. */
  public static final class State {
    public String hash;
    public String salt;

    /** Digest of {@code salt:code}; absent on states written before SHA-512, which used SHA-256. */
    public String alg;
    public long sentAt;
    public int attempts;

    public boolean outstanding(int ttl) {
      return hash != null && Time.currentTime() <= sentAt + ttl;
    }
  }

  public static State load(AuthenticationSessionModel authSession, String note) {
    String value = authSession.getAuthNote(note);
    if (value == null) return null;
    try {
      return NativeAuthJson.read(value, State.class);
    } catch (IOException e) {
      return null;
    }
  }

  public static void save(AuthenticationSessionModel authSession, String note, State state) {
    authSession.setAuthNote(note, NativeAuthJson.write(state));
  }

  /** Generates a code, delivers it and returns the stored state; throws when delivery failed. */
  public static State send(
      AuthenticationSessionModel authSession,
      String note,
      NativeOtpSender sender,
      RealmModel realm,
      UserModel user,
      int digits,
      int ttl)
      throws NativeOtpException {
    String code = SecretGenerator.getInstance().randomString(digits, SecretGenerator.DIGITS);
    State state = new State();
    state.alg = ALG;
    state.salt = SecretGenerator.getInstance().randomString(16);
    state.hash = hash(state.alg, state.salt, code);
    state.sentAt = Time.currentTime();
    state.attempts = 0;
    sender.send(realm, user, code, ttl);
    save(authSession, note, state);
    return state;
  }

  /**
   * Whether {@code code} is the one this state was sent for. The comparison is constant-time
   * ({@link MessageDigest#isEqual}), so its timing says nothing about how much of the code matched.
   */
  public static boolean matches(State state, String code) {
    if (state == null || state.hash == null || state.salt == null || code == null) return false;
    String alg = state.alg == null ? LEGACY_ALG : state.alg;
    if (!ALG.equals(alg) && !LEGACY_ALG.equals(alg)) return false;
    byte[] expected = state.hash.getBytes(StandardCharsets.US_ASCII);
    byte[] actual = hash(alg, state.salt, code).getBytes(StandardCharsets.US_ASCII);
    return MessageDigest.isEqual(expected, actual);
  }

  /**
   * A state no code matches, shaped like a real one (a random salt and the hash of a random code
   * that is never sent), for flows that must not reveal whether a code was sent at all.
   */
  public static State unmatchable() {
    State state = new State();
    state.alg = ALG;
    state.salt = SecretGenerator.getInstance().randomString(16);
    state.hash = hash(ALG, state.salt, SecretGenerator.getInstance().randomString(32));
    state.sentAt = Time.currentTime();
    state.attempts = 0;
    return state;
  }

  /** SHA-512 for new codes (CNSA 2.0 lists SHA-384/512); SHA-256 is still accepted for states sent before. */
  static final String ALG = "SHA-512";

  static final String LEGACY_ALG = "SHA-256";

  /** Hex of {@code alg(salt + ":" + code)}. */
  public static String hash(String alg, String salt, String code) {
    try {
      byte[] digest = MessageDigest.getInstance(alg).digest((salt + ":" + code).getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(digest);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  public static int intOrDefault(String value, int fallback) {
    try {
      return value == null || value.isBlank() ? fallback : Integer.parseInt(value.trim());
    } catch (NumberFormatException e) {
      return fallback;
    }
  }
}
