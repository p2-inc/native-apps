package io.phasetwo.keycloak.nativeauth.otp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class OtpCodesTest {

  static OtpCodes.State state(String alg, String salt, String code) {
    OtpCodes.State state = new OtpCodes.State();
    state.alg = alg;
    state.salt = salt;
    state.hash = OtpCodes.hash(alg == null ? "SHA-256" : alg, salt, code);
    return state;
  }

  @Test
  void newCodesUseSha512() {
    assertEquals("SHA-512", OtpCodes.ALG);
    assertEquals(128, OtpCodes.hash(OtpCodes.ALG, "salt", "123456").length());
  }

  @Test
  void theSentCodeMatchesAndOthersDoNot() {
    OtpCodes.State state = state("SHA-512", "s4lt", "123456");
    assertTrue(OtpCodes.matches(state, "123456"));
    assertFalse(OtpCodes.matches(state, "123457"));
    assertFalse(OtpCodes.matches(state, "12345"));
    assertFalse(OtpCodes.matches(state, ""));
    assertFalse(OtpCodes.matches(state, null));
  }

  @Test
  void aStateWrittenBeforeSha512StillMatches() {
    // States in flight during an upgrade carry no alg and a SHA-256 hash.
    OtpCodes.State legacy = state(null, "s4lt", "654321");
    assertEquals(64, legacy.hash.length());
    assertTrue(OtpCodes.matches(legacy, "654321"));
    assertFalse(OtpCodes.matches(legacy, "654320"));
  }

  @Test
  void anUnknownAlgorithmNeverMatches() {
    OtpCodes.State state = state("SHA-512", "s4lt", "123456");
    state.alg = "MD5";
    assertFalse(OtpCodes.matches(state, "123456"));
  }

  @Test
  void anUnmatchableStateLooksRealAndMatchesNothing() {
    OtpCodes.State phantom = OtpCodes.unmatchable();
    assertEquals("SHA-512", phantom.alg);
    assertEquals(128, phantom.hash.length());
    assertEquals(16, phantom.salt.length());
    for (int i = 0; i < 1000; i++) {
      assertFalse(OtpCodes.matches(phantom, String.format("%06d", i)));
    }
  }

  @Test
  void incompleteStatesNeverMatch() {
    assertFalse(OtpCodes.matches(null, "123456"));
    OtpCodes.State noHash = state("SHA-512", "s4lt", "123456");
    noHash.hash = null;
    assertFalse(OtpCodes.matches(noHash, "123456"));
    OtpCodes.State noSalt = state("SHA-512", "s4lt", "123456");
    noSalt.salt = null;
    assertFalse(OtpCodes.matches(noSalt, "123456"));
  }
}
