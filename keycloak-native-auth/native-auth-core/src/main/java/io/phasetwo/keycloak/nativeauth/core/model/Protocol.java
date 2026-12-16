package io.phasetwo.keycloak.nativeauth.core.model;

/**
 * Wire-level constants of the Keycloak Native Authentication Profile (spec/03). Parameter names are
 * form fields on {@code POST /native-auth/challenge}; error codes are the {@code error} values of
 * spec/03 §3.
 */
public final class Protocol {

  private Protocol() {}

  public static final String VERSION = "1";
  public static final String FIPA_DRAFT = "draft-ietf-oauth-first-party-apps-04";

  /** Provider id of the realm resource; yields {@code /realms/{realm}/native-auth}. */
  public static final String RESOURCE_ID = "native-auth";

  // ---- request parameters (spec/03 §2) ----
  public static final String CLIENT_ID = "client_id";
  public static final String RESPONSE_TYPE = "response_type";
  public static final String SCOPE = "scope";
  public static final String CODE_CHALLENGE = "code_challenge";
  public static final String CODE_CHALLENGE_METHOD = "code_challenge_method";
  public static final String ACR_VALUES = "acr_values";
  /**
   * OIDC {@code claims} request parameter (JSON). The native endpoint reads the {@code id_token.acr}
   * member: an essential {@code acr} forces the requested level (spec/03 §2.1, §3.5).
   */
  public static final String CLAIMS = "claims";
  /** Longest accepted {@code claims} value. */
  public static final int CLAIMS_MAX_LENGTH = 4096;
  public static final String MAX_AGE = "max_age";
  public static final String LOGIN_HINT = "login_hint";
  /** The organization to sign in to (keycloak-orgs, spec/03 §4.20), its id or (by configuration) its name. */
  public static final String ACCOUNT_HINT = "account_hint";
  public static final String PROMPT = "prompt";
  /** OIDC "prompt=create" (Initiating User Registration via OpenID Connect): same as {@code native_flow=registration}. */
  public static final String PROMPT_CREATE = "create";
  /**
   * Initial parameter choosing what the flow does (spec/22 phase 3): {@link #NATIVE_FLOW_LOGIN} (default),
   * {@link #NATIVE_FLOW_REGISTRATION} or {@link #NATIVE_FLOW_RESET_CREDENTIALS}.
   */
  public static final String NATIVE_FLOW = "native_flow";
  public static final String NATIVE_FLOW_LOGIN = "login";
  public static final String NATIVE_FLOW_REGISTRATION = "registration";
  public static final String NATIVE_FLOW_RESET_CREDENTIALS = "reset_credentials";
  public static final String NONCE = "nonce";
  public static final String UI_LOCALES = "ui_locales";
  public static final String AUTH_SESSION = "auth_session";
  public static final String DEVICE_NAME = "device_name";
  public static final String DEVICE_ID = "device_id";
  /**
   * Application-initiated action (spec/21): the alias of a required action to run after the user is
   * authenticated, like Keycloak's {@code kc_action} authorization parameter.
   */
  public static final String KC_ACTION = "kc_action";
  /** Outcome of the {@link #KC_ACTION} in the success body: {@code success}, {@code cancelled} or {@code error} (spec/21). */
  public static final String KC_ACTION_STATUS = "kc_action_status";
  public static final String CHALLENGE_TYPE = "challenge_type";
  public static final String CHALLENGE_ID = "challenge_id";
  public static final String ACTION = "action";

  public static final String ACTION_CANCEL = "cancel";
  public static final String ACTION_RESEND = "resend";
  public static final String ACTION_SELECT = "select";
  /** {@code push}: read the challenge status (spec/03 §4.7). */
  public static final String ACTION_POLL = "poll";
  /** {@code push_enrollment}: the device enrolled through the device API, check for the credential (spec/03 §4.15). */
  public static final String ACTION_CHECK = "check";
  /** Declines a descriptor that carries {@code skippable: true} (spec/03 §4.11). */
  public static final String ACTION_SKIP = "skip";

  // ---- extension parameters (spec/03 §2.3) ----
  public static final String EXTENSION_PARAM_PREFIX = "x_";
  public static final int EXTENSION_PARAM_MAX_COUNT = 16;
  public static final int EXTENSION_PARAM_MAX_NAME_LENGTH = 64;
  public static final int EXTENSION_PARAM_MAX_VALUE_LENGTH = 2048;

  // ---- challenge-type specific continuation fields (spec/03 §4) ----
  public static final String USERNAME = "username";
  public static final String PASSWORD = "password";
  public static final String TOTP = "totp";
  public static final String CREDENTIAL_ID = "credential_id";
  // passkey (spec/03 §4.3) and passkey_registration (§4.4, §6)
  public static final String CLIENT_DATA_JSON = "client_data_json";
  public static final String AUTHENTICATOR_DATA = "authenticator_data";
  public static final String SIGNATURE = "signature";
  public static final String USER_HANDLE = "user_handle";
  public static final String ATTESTATION_OBJECT = "attestation_object";
  public static final String TRANSPORTS = "transports";
  public static final String LABEL = "label";
  public static final String REGISTRATION_ID = "registration_id";
  // otp (spec/03 §4.6)
  public static final String OTP = "otp";
  // recovery_code (spec/03 §4.8)
  public static final String RECOVERY_CODE = "recovery_code";
  // update_password (spec/03 §4.12): PASSWORD plus
  public static final String PASSWORD_CONFIRM = "password_confirm";
  /** update_password param and answer: sign out the user's other sessions after the change (spec/21). */
  public static final String LOGOUT_OTHER_SESSIONS = "logout_other_sessions";
  // verify_email (spec/03 §4.13)
  public static final String CODE = "code";
  // terms (spec/03 §4.14)
  public static final String ACCEPTED = "accepted";
  // push_enrollment (spec/03 §4.15): the device-signed enrolment JWT
  public static final String TOKEN = "token";
  // pin (spec/03 §4.17) and pin_setup (§4.18)
  public static final String PIN = "pin";
  public static final String PIN_CONFIRM = "pin_confirm";
  /** {@code captcha}: the solved puzzle, ALTCHA's base64 JSON payload (spec/03 §4.22). */
  public static final String PAYLOAD = "payload";
  // redirect_to_web (spec/03 §3.4) and step-up (§5, §6)
  public static final String REQUEST_URI = "request_uri";
  public static final String REDIRECT_URI = "redirect_uri";
  public static final String STATE = "state";
  public static final String REASON = "reason";
  public static final String EXPIRES_IN = "expires_in";
  // SSO cookie session (spec/22 §6)
  /** One-time code that sets Keycloak's browser SSO cookie for the user session of a post-login {@code auth_session}. */
  public static final String SSO_CODE = "sso_code";
  public static final String CODE_VERIFIER = "code_verifier";
  /** Where the browser posts {@link #SSO_CODE} (a top-level form navigation). */
  public static final String COOKIE_ENDPOINT = "cookie_endpoint";
  /** Query parameter on the return to the app: {@code set} once the cookie is set. */
  public static final String SSO_COOKIE = "sso_cookie";
  public static final String SSO_COOKIE_SET = "set";
  /**
   * {@code response_mode=json} on the cookie request: the credentialed {@code fetch} form (spec/22
   * §6.3), answered with JSON and credentialed CORS instead of a {@code 303}.
   */
  public static final String RESPONSE_MODE = "response_mode";
  public static final String RESPONSE_MODE_JSON = "json";
  /** The user session id ({@code sid} of the app's ID token) the status check compares the browser's cookie with. */
  public static final String SID = "sid";
  /** The status check's answer: whether the browser's Keycloak cookie belongs to that user session. */
  public static final String ACTIVE = "active";

  // ---- error codes (spec/03 §3) ----
  public static final String ERR_INSUFFICIENT_AUTHORIZATION = "insufficient_authorization";
  public static final String ERR_REDIRECT_TO_WEB = "redirect_to_web";
  public static final String ERR_INVALID_REQUEST = "invalid_request";
  public static final String ERR_INVALID_SESSION = "invalid_session";
  public static final String ERR_INVALID_DPOP_PROOF = "invalid_dpop_proof";
  public static final String ERR_INVALID_CLIENT = "invalid_client";
  public static final String ERR_ACCESS_DENIED = "access_denied";
  /**
   * The login finished below the level of an essential {@code acr} (OpenID Connect Core 1.0
   * errata / RFC 9470 name; spec/03 §3.5).
   */
  public static final String ERR_UNMET_AUTHENTICATION_REQUIREMENTS = "unmet_authentication_requirements";
  public static final String ERR_SLOW_DOWN = "slow_down";
  public static final String ERR_CLIENT_ATTESTATION_REQUIRED = "client_attestation_required";
  public static final String ERR_SERVER_ERROR = "server_error";
  /** RFC 6750 error for the bearer-authenticated endpoints (spec/03 §6). */
  public static final String ERR_INVALID_TOKEN = "invalid_token";
  /** RFC 6749: the client may not use this endpoint (the SSO cookie setting is off, spec/22 §6). */
  public static final String ERR_UNAUTHORIZED_CLIENT = "unauthorized_client";
  /** RFC 6749: the one-time code is unknown, used, expired, or its verifier does not match (spec/22 §6). */
  public static final String ERR_INVALID_GRANT = "invalid_grant";

  // ---- descriptor error codes (spec/03 §3.3 / §4) ----
  public static final String DESC_ERR_INVALID_CREDENTIAL = "invalid_credential";
  public static final String DESC_ERR_INVALID_USER = "invalid_user";
  public static final String DESC_ERR_MISSING_CREDENTIAL = "missing_credential";
  /** {@code passkey_registration}: the attestation did not verify (spec/03 §4.4). */
  public static final String DESC_ERR_INVALID_ATTESTATION = "invalid_attestation";
  /** {@code otp}: the code expired or was consumed by too many attempts; resend (spec/03 §4.6). */
  public static final String DESC_ERR_EXPIRED_CODE = "expired_code";
  /** {@code otp}: {@code action=resend} before {@code resend_allowed_at} (spec/03 §4.6). */
  public static final String DESC_ERR_RESEND_TOO_SOON = "resend_too_soon";
  /** {@code update_password}: {@code password_confirm} differs (spec/03 §4.12). */
  public static final String DESC_ERR_PASSWORD_MISMATCH = "password_mismatch";
  /** {@code update_password}: the realm's password policy rejected the value (spec/03 §4.12). */
  public static final String DESC_ERR_INVALID_PASSWORD = "invalid_password";
  /** {@code push}: the device user refused the sign-in (spec/03 §4.7). */
  public static final String DESC_ERR_DENIED = "denied";
  /** {@code push}: the challenge expired unanswered (spec/03 §4.7). */
  public static final String DESC_ERR_EXPIRED = "expired";
  /** {@code pin}: the PIN reached its attempt limit and must be reset (spec/03 §4.17). */
  public static final String DESC_ERR_CREDENTIAL_LOCKED = "credential_locked";
  /** {@code pin_setup}: {@code pin_confirm} differs (spec/03 §4.18). */
  public static final String DESC_ERR_PIN_MISMATCH = "pin_mismatch";
  /** {@code pin_setup}: not exactly {@code length} digits (spec/03 §4.18). */
  public static final String DESC_ERR_INVALID_FORMAT = "invalid_format";
  /** {@code pin_setup}: rejected as easy to guess (spec/03 §4.18). */
  public static final String DESC_ERR_WEAK_PIN = "weak_pin";
  /** {@code registration}: one or more fields were refused; {@code params.field_errors} names them (spec/22). */
  public static final String DESC_ERR_INVALID_PROFILE = "invalid_profile";
  /** {@code organization_select}: the answer is not one of the user's organizations (spec/03 §4.20). */
  public static final String DESC_ERR_INVALID_ORGANIZATION = "invalid_organization";
  /** {@code captcha}: the solution was wrong, tampered with, used before or issued for another flow (spec/03 §4.22). */
  public static final String DESC_ERR_INVALID_CAPTCHA = "invalid_captcha";

  // ---- Keycloak client / realm attributes ----
  public static final String CLIENT_ATTR_ENABLED = "native-auth.enabled";
  public static final String ATTR_FLOW_ALIAS = "native-auth.flow-alias";
  public static final String ATTR_CODE_REDIRECT_URI_MODE = "native-auth.code-redirect-uri-mode";
  public static final String ATTR_CODE_REDIRECT_URI = "native-auth.code-redirect-uri";
  /** Realm attribute: max age (s) of the authentication behind a token used for passkey registration (spec/07 §5). */
  public static final String ATTR_PASSKEY_REGISTRATION_MAX_AGE = "native-auth.passkey-registration-max-age";
  public static final int DEFAULT_PASSKEY_REGISTRATION_MAX_AGE = 300;
  public static final String DEFAULT_FLOW_ALIAS = "native";
  /** Client / realm attribute: the flow behind {@code native_flow=registration} (spec/22 phase 3). */
  public static final String ATTR_REGISTRATION_FLOW_ALIAS = "native-auth.registration-flow-alias";
  public static final String DEFAULT_REGISTRATION_FLOW_ALIAS = "native-registration";
  /** Client / realm attribute: the flow behind {@code native_flow=reset_credentials} (spec/22 phase 3). */
  public static final String ATTR_RESET_CREDENTIALS_FLOW_ALIAS = "native-auth.reset-credentials-flow-alias";
  public static final String DEFAULT_RESET_CREDENTIALS_FLOW_ALIAS = "native-reset-credentials";
  /** Client attribute: {@code redirect_uri} used for {@code redirect_to_web} (spec/03 §3.4); defaults to the first registered one. */
  public static final String CLIENT_ATTR_WEB_FALLBACK_REDIRECT_URI = "native-auth.web-fallback-redirect-uri";
  /**
   * Client attribute (spec/22 §6): {@code true} lets the client trade its post-login {@code auth_session}
   * for a one-time code that sets Keycloak's browser SSO cookie. Off by default.
   */
  public static final String CLIENT_ATTR_WEB_SSO_COOKIE = "native-auth.web-sso-cookie";
  public static final String CLIENT_ATTR_WEB_SSO_COOKIE_ALLOW_WITHOUT_DPOP = "native-auth.web-sso-cookie-allow-without-dpop";
  /** Provider id of the native passkey-registration required action (spec/03 §4.4); referenced by {@code native-passkey}'s enrol-on-first-login. */
  public static final String PASSKEY_REGISTER_ACTION = "native-passkey-register";
  /** Realm attribute: {@code true} restricts {@code /passkey/register/*} to tokens issued to native-enabled clients (spec/11 D5). */
  public static final String ATTR_PASSKEY_REGISTRATION_NATIVE_CLIENTS_ONLY = "native-auth.passkey-registration-native-clients-only";
  /** Realm attributes: fallback configuration of {@code native-terms} (spec/03 §4.14) when the required action has no config. */
  /**
   * Realm attribute: what the endpoint does when the flow reaches an execution that cannot produce a
   * native challenge (spec/03 §3.4): {@code error} (default, {@code 500 server_error}) or {@code
   * redirect_to_web}.
   */
  public static final String ATTR_NON_NATIVE_EXECUTION = "native-auth.non-native-execution";

  public static final String ATTR_TERMS_TEXT = "native-auth.terms-text";
  public static final String ATTR_TERMS_URL = "native-auth.terms-url";
  public static final String ATTR_TERMS_VERSION = "native-auth.terms-version";

  /** Sentinel redirect URI stored with the code when {@code code-redirect-uri-mode=sentinel}. */
  public static final String SENTINEL_REDIRECT_URI = "urn:keycloak:native-auth";

  /** {@code organization_select} answer (spec/03 §4.20). */
  public static final String ORGANIZATION_ID = "organization_id";
}
