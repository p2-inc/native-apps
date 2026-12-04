package io.phasetwo.keycloak.nativeauth.captcha;

import io.phasetwo.keycloak.botprotection.BotProtection;
import io.phasetwo.keycloak.botprotection.auth.CaptchaGate;
import io.phasetwo.keycloak.botprotection.auth.ExecutionConfig;
import io.phasetwo.keycloak.botprotection.config.RealmVendorConfig;
import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.Reason;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import io.phasetwo.keycloak.botprotection.policy.VerdictPolicy;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.altcha.AltchaBinding;
import io.phasetwo.keycloak.botprotection.verifier.altcha.AltchaChallenge;
import io.phasetwo.keycloak.botprotection.verifier.altcha.AltchaVerifier;
import io.phasetwo.keycloak.nativeauth.authenticators.NativeAuthenticatorBase;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeDescriptor;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import io.phasetwo.keycloak.nativeauth.core.model.Protocol;
import io.phasetwo.keycloak.nativeauth.core.spi.NativeRequestContext;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.events.Details;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * {@code native-captcha} (spec/03 §4.22): an ALTCHA proof of work in the native login, verified
 * inside Keycloak by keycloak-bot-protection before the username step.
 *
 * <p>The puzzle travels inline in the descriptor's {@code params} (no separate fetch), is bound to
 * this authentication session and client through an {@link AltchaBinding} that is signed into it and
 * never sent, and the client answers with ALTCHA's base64 JSON payload in {@code payload}. The
 * verdict goes through bot-protection's {@link VerdictPolicy} and {@link CaptchaGate#record}, so the
 * execution's {@code bp-mode} (enforce or monitor), the {@code bp.verdict} auth note that {@code
 * ext-condition-bot-risk} reads, the {@code bp_*} event details and the metrics work as for the
 * browser steps. Every refused answer comes back with a fresh puzzle; a missing or unusable vendor
 * configuration fails closed in both modes.
 *
 * <p>Limits: bot-protection's per-address, per-realm issuance limit ({@code challenge-rate-limit},
 * shared with the browser pages' challenge endpoint) ends the flow with {@code 429 slow_down}; and
 * {@code max-puzzles}, counted per authentication session in bot-protection's store, ends it with
 * {@code 403 access_denied} so one flow cannot farm puzzles.
 */
public class NativeCaptchaAuthenticator extends NativeAuthenticatorBase {

  /** The action signed into the puzzle and expected back; {@code bp-action} on the execution overrides it. */
  static final String DEFAULT_ACTION = "native-login";

  /** First part of the binding: what the puzzle is for. */
  static final String BINDING_PURPOSE = "native-auth";

  static final String CONFIG_MAX_PUZZLES = "max-puzzles";
  static final int DEFAULT_MAX_PUZZLES = 5;
  static final String VENDOR = AltchaVerifier.VENDOR;
  static final String CREDENTIAL_TYPE = "captcha";

  /** Request attribute: the puzzle issued in this request, for {@link #describe}. */
  static final String ATTR_PUZZLE = "native-auth.captcha.puzzle";

  /** Store key namespace of the per-flow limit. */
  static final String STORE_PREFIX = ":native-captcha-flow:";

  static final String MSG_LABEL = "Verify that you are not a bot";
  static final String MSG_FAILED = "The verification failed; solve the new puzzle";
  static final String MSG_EXPIRED = "The puzzle expired; solve the new one";
  static final String MSG_MISSING = "payload is required";
  static final String MSG_TOO_MANY = "Too many verification attempts; start again";
  static final String MSG_SLOW_DOWN = "Too many verification requests; try again later";

  private final VerdictPolicy policy = new VerdictPolicy();

  @Override
  public ChallengeType challengeType() {
    return ChallengeType.CAPTCHA;
  }

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    if (!NativeRequestContext.isNative(context)) {
      super.authenticate(context);
      return;
    }
    if (isStepUp(context.getAuthenticationSession())) {
      // A step-up already holds a post-login auth_session (spec/03 §5): the user is not anonymous.
      context.success();
      return;
    }
    if (!issue(context)) return;
    challenge(context, buildChallengeSet(context, null), false, null);
  }

  /** The descriptor with the puzzle issued for this request ({@link #issue}). */
  @Override
  public ChallengeDescriptor describe(AuthenticationFlowContext context, AuthenticationExecutionModel execution) {
    ChallengeDescriptor d = new ChallengeDescriptor(ChallengeType.CAPTCHA).setLabel(MSG_LABEL);
    d.param("vendor", VENDOR);
    if (context.getSession().getAttribute(ATTR_PUZZLE) instanceof AltchaChallenge puzzle) {
      d.param("algorithm", puzzle.algorithm());
      d.param("challenge", puzzle.challenge());
      d.param("salt", puzzle.salt());
      d.param("maxnumber", puzzle.maxnumber());
      d.param("signature", puzzle.signature());
    }
    return d;
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    Optional<Altcha> altcha = altcha(context);
    if (altcha.isEmpty()) {
      notConfigured(context);
      return;
    }
    ExecutionConfig config = new ExecutionConfig(context.getAuthenticatorConfig());
    String action = config.action(DEFAULT_ACTION);
    VerificationRequest request =
        VerificationRequest.builder()
            .token(param(context, Protocol.PAYLOAD))
            .expectedAction(action)
            .requestId(UUID.randomUUID().toString())
            .build();
    VerificationResult result = altcha.get().verifier().verify(altcha.get().config(), request, binding(context));
    Verdict verdict = policy.decide(result, config.policy(action, Set.of()));
    CaptchaGate gate = new CaptchaGate(context.getSession(), context.getRealm(), context.getAuthenticatorConfig(), DEFAULT_ACTION);
    gate.record(context.getEvent(), context.getAuthenticationSession(), verdict);

    if (verdict.decision() != Decision.BLOCK) {
      context.getEvent().detail(Details.CREDENTIAL_TYPE, CREDENTIAL_TYPE);
      context.success();
      return;
    }
    if (verdict.reason() == Reason.NOT_CONFIGURED) {
      notConfigured(context);
      return;
    }
    log.debugf("native-captcha: refused (%s, %s)", verdict.reason(), result.getVendorErrorCodes());
    context.getEvent().clone().error(verdict.reason().eventError());
    String code;
    String message;
    if (result.getStatus() == VerificationStatus.MISSING) {
      code = Protocol.DESC_ERR_MISSING_CREDENTIAL;
      message = MSG_MISSING;
    } else if (result.getVendorErrorCodes().contains("expired")) {
      code = Protocol.DESC_ERR_EXPIRED;
      message = MSG_EXPIRED;
    } else {
      code = Protocol.DESC_ERR_INVALID_CAPTCHA;
      message = MSG_FAILED;
    }
    // A fresh puzzle with the error; a refused answer is not a failed login (no user is known yet).
    if (!issue(context)) return;
    rechallenge(context, code, message);
  }

  // ---------------------------------------------------------------------------------------------

  /** The realm's ALTCHA configuration and verifier, or empty when the realm cannot issue puzzles. */
  record Altcha(AltchaVerifier verifier, VendorConfig config) {}

  static Optional<Altcha> altcha(AuthenticationFlowContext context) {
    KeycloakSession session = context.getSession();
    Optional<VendorConfig> config = RealmVendorConfig.resolve(session, context.getRealm());
    if (config.isEmpty() || !VENDOR.equals(config.get().vendor())) return Optional.empty();
    if (!(session.getProvider(CaptchaVerifierProvider.class, VENDOR) instanceof AltchaVerifier verifier)) {
      return Optional.empty();
    }
    if (!verifier.validate(config.get()).isEmpty()) return Optional.empty();
    return Optional.of(new Altcha(verifier, config.get()));
  }

  /**
   * Issues a puzzle for this request's descriptor after both limits; on a limit or a configuration
   * problem ends the flow and returns false.
   */
  private boolean issue(AuthenticationFlowContext context) {
    Optional<Altcha> altcha = altcha(context);
    if (altcha.isEmpty()) {
      notConfigured(context);
      return false;
    }
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    RealmModel realm = context.getRealm();
    int maxPuzzles = maxPuzzles(context.getAuthenticatorConfig());
    Duration window =
        Duration.ofSeconds(Math.max(realm.getAccessCodeLifespanLogin(), altcha.get().verifier().settings(altcha.get().config()).ttl().toSeconds()));
    BotProtectionStoreProvider store = context.getSession().getProvider(BotProtectionStoreProvider.class);
    if (store == null || !store.tryAcquire(realm.getId() + STORE_PREFIX + flowKey(authSession), maxPuzzles, window)) {
      deny(context, MSG_TOO_MANY, null, "flow_limit");
      return false;
    }
    if (!altcha.get().verifier().tryIssue(altcha.get().config(), context.getConnection().getRemoteAddr())) {
      deny(context, MSG_SLOW_DOWN, (int) AltchaVerifier.RATE_WINDOW.toSeconds(), "rate_limited");
      return false;
    }
    String action = new ExecutionConfig(context.getAuthenticatorConfig()).action(DEFAULT_ACTION);
    AltchaChallenge puzzle;
    try {
      puzzle = altcha.get().verifier().challenge(altcha.get().config(), action, binding(context));
    } catch (IllegalArgumentException | IllegalStateException e) {
      // A bp-action longer than 64 characters, or a realm without an HS512 key.
      log.warnf("native-captcha: cannot issue a puzzle in realm %s: %s", realm.getName(), e.getMessage());
      notConfigured(context);
      return false;
    }
    context.getSession().setAttribute(ATTR_PUZZLE, puzzle);
    return true;
  }

  /** Signed into the puzzle, never sent: a solution only verifies in the flow and client it was issued to. */
  static AltchaBinding binding(AuthenticationFlowContext context) {
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    return AltchaBinding.of(BINDING_PURPOSE, flowKey(authSession), authSession.getClient().getClientId());
  }

  static String flowKey(AuthenticationSessionModel authSession) {
    return authSession.getParentSession().getId() + "." + authSession.getTabId();
  }

  /** Ends the flow: {@code 403 access_denied}, or {@code 429 slow_down} with {@code retryAfter}. */
  private void deny(AuthenticationFlowContext context, String description, Integer retryAfter, String reason) {
    KeycloakSession session = context.getSession();
    session.setAttribute(NativeRequestContext.SESSION_ATTR_FAILURE_DESCRIPTION, description);
    if (retryAfter != null) session.setAttribute(NativeRequestContext.SESSION_ATTR_FAILURE_RETRY_AFTER, retryAfter);
    context.getEvent().detail(BotProtection.DETAIL_REASON, reason);
    context.failure(AuthenticationFlowError.ACCESS_DENIED);
  }

  /** No usable ALTCHA configuration: fail closed, in monitor mode too ({@code 500 server_error}). */
  private void notConfigured(AuthenticationFlowContext context) {
    log.warnf(
        "Realm %s has a native-captcha step but no usable ALTCHA configuration (bot-protection vendor 'altcha'); failing closed",
        context.getRealm().getName());
    context.getEvent().detail(BotProtection.DETAIL_REASON, "NOT_CONFIGURED");
    context.failure(AuthenticationFlowError.INTERNAL_ERROR);
  }

  private static boolean isStepUp(AuthenticationSessionModel authSession) {
    return "true".equals(authSession.getClientNote(NativeRequestContext.CLIENT_NOTE_STEP_UP));
  }

  static int maxPuzzles(AuthenticatorConfigModel config) {
    Map<String, String> c = config == null || config.getConfig() == null ? Map.of() : config.getConfig();
    String v = c.get(CONFIG_MAX_PUZZLES);
    if (v == null || v.isBlank()) return DEFAULT_MAX_PUZZLES;
    try {
      int n = Integer.parseInt(v.trim());
      return n > 0 ? n : DEFAULT_MAX_PUZZLES;
    } catch (NumberFormatException e) {
      return DEFAULT_MAX_PUZZLES;
    }
  }
}
