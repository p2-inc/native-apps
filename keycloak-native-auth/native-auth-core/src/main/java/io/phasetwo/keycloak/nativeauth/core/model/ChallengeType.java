package io.phasetwo.keycloak.nativeauth.core.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/** Challenge types of spec/03 §4. The wire value is the snake_case {@link #wire()} string. */
public enum ChallengeType {
  USERNAME("username"),
  PASSWORD("password"),
  PASSKEY("passkey"),
  PASSKEY_REGISTRATION("passkey_registration"),
  TOTP("totp"),
  OTP("otp"),
  PUSH("push"),
  RECOVERY_CODE("recovery_code"),
  SELECT("select"),
  /** Native required actions (spec/03 §4.12–§4.14). */
  UPDATE_PASSWORD("update_password"),
  VERIFY_EMAIL("verify_email"),
  TERMS("terms"),
  /** Push-MFA enrolment mid-flow (spec/03 §4.15). */
  PUSH_ENROLLMENT("push_enrollment"),
  /**
   * PIN extension (spec/03 §4.17, §4.18, spec/20): the PIN factor and its set-PIN required action.
   * Advertised only when {@code native-auth-pin} is installed.
   */
  PIN("pin"),
  PIN_SETUP("pin_setup"),
  /** New-user registration from the declarative user profile (spec/22 phase 3). */
  REGISTRATION("registration"),
  /**
   * Organization extension (spec/03 §4.20): pick the active organization among the user's
   * memberships. Advertised only when {@code native-auth-orgs} and keycloak-orgs are installed.
   */
  ORGANIZATION_SELECT("organization_select"),
  /**
   * Magic-link extension (spec/03 §4.21): an emailed link approves the sign-in, the client polls.
   * Advertised only when {@code native-auth-magic-link} and keycloak-magic-link are installed.
   */
  MAGIC_LINK("magic_link"),
  /**
   * Captcha extension (spec/03 §4.22): an ALTCHA proof of work verified before the username step.
   * Advertised only when {@code native-auth-captcha} and keycloak-bot-protection are installed and
   * the realm's bot-protection vendor is {@code altcha}.
   */
  CAPTCHA("captcha"),
  REDIRECT_TO_WEB("redirect_to_web");

  private final String wire;

  ChallengeType(String wire) {
    this.wire = wire;
  }

  @JsonValue
  public String wire() {
    return wire;
  }

  @JsonCreator
  public static ChallengeType fromWire(String value) {
    if (value == null) return null;
    for (ChallengeType t : values()) {
      if (t.wire.equals(value)) return t;
    }
    return null;
  }
}
