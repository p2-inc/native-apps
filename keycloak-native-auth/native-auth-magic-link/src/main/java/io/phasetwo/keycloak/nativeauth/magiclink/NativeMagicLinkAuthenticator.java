package io.phasetwo.keycloak.nativeauth.magiclink;

import io.phasetwo.keycloak.magic.MagicLink;
import io.phasetwo.keycloak.magic.auth.magic.continuation.MagicLinkContinuationActionToken;
import io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants;
import io.phasetwo.keycloak.nativeauth.authenticators.NativeAuthenticatorBase;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeDescriptor;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import io.phasetwo.keycloak.nativeauth.core.model.Protocol;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * {@code native-magic-link} (spec/03 §4.21): keycloak-magic-link's continuation link in a native
 * login. The link is emailed (only when this is the single option or the client asks with {@code
 * action=resend}, like an OTP); the client polls with {@code action=poll} until the link is opened,
 * on any device. Opening it runs keycloak-magic-link's own action-token handler, which marks this
 * authentication session confirmed ({@code SESSION_CONFIRMED}, {@code MLC_STATE=confirmed}) and
 * shows its confirmation page; the next poll completes the step. The email, the token and the notes
 * are keycloak-magic-link's, so the browser and the native variant share its template and expiry.
 */
public class NativeMagicLinkAuthenticator extends NativeAuthenticatorBase {

  static final String AUTH_NOTE_SENT_AT = "native-auth.magic-link.sent-at";
  static final String CONFIG_POLL_INTERVAL = "poll-interval";
  static final String CONFIG_RESEND_COOLDOWN = "resend-cooldown";
  static final int DEFAULT_TIMEOUT_MINUTES = 10;
  static final int DEFAULT_POLL_INTERVAL = 3;
  static final int DEFAULT_RESEND_COOLDOWN = 30;
  static final String CREDENTIAL_TYPE = "magic-link";

  @Override
  public ChallengeType challengeType() {
    return ChallengeType.MAGIC_LINK;
  }

  @Override
  public boolean requiresUser() {
    return true;
  }

  /** Offered to users with a valid email address. */
  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return user.getEmail() != null && MagicLink.isValidEmail(user.getEmail());
  }

  @Override
  public ChallengeDescriptor describe(AuthenticationFlowContext context, AuthenticationExecutionModel execution) {
    Settings s = settings(context.getRealm().getAuthenticatorConfigById(execution.getAuthenticatorConfig()));
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    ChallengeDescriptor d =
        new ChallengeDescriptor(ChallengeType.MAGIC_LINK).setLabel("Email me a sign-in link").param("poll_interval", s.pollInterval);
    UserModel user = context.getUser();
    if (user != null && user.getEmail() != null) d.param("email_masked", mask(user.getEmail()));
    boolean pending = MagicLinkConstants.STATE_PENDING.equals(authSession.getAuthNote(MagicLinkConstants.MLC_STATE));
    d.param("sent", pending);
    if (pending) {
      String exp = authSession.getClientNote(MagicLinkConstants.AUTH_SESSION_EXP);
      if (exp != null) d.param("expires_at", Long.parseLong(exp));
      d.param("status", "pending");
    }
    String sentAt = authSession.getAuthNote(AUTH_NOTE_SENT_AT);
    if (sentAt != null) d.param("resend_allowed_at", Long.parseLong(sentAt) + s.cooldown);
    return d;
  }

  /** The link goes out unasked only when it is the single option and none was sent in this session. */
  @Override
  public void prepare(AuthenticationFlowContext context, AuthenticationExecutionModel execution, ChallengeDescriptor descriptor, boolean required) {
    if (!required || context.getUser() == null || descriptor.getError() != null) return;
    if (context.getAuthenticationSession().getAuthNote(AUTH_NOTE_SENT_AT) != null) return;
    send(context, context.getRealm().getAuthenticatorConfigById(execution.getAuthenticatorConfig()));
    descriptor.getParams().putAll(describe(context, execution).getParams());
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    UserModel user = context.getUser();
    if (!checkUserEnabled(context, user)) return;
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    String action = param(context, Protocol.ACTION);
    if (Protocol.ACTION_RESEND.equals(action)) {
      Settings s = settings(context.getAuthenticatorConfig());
      String sentAt = authSession.getAuthNote(AUTH_NOTE_SENT_AT);
      if (sentAt != null && Time.currentTime() < Long.parseLong(sentAt) + s.cooldown) {
        rechallenge(context, Protocol.DESC_ERR_RESEND_TOO_SOON, "Wait before requesting another link");
        return;
      }
      send(context, context.getAuthenticatorConfig());
      challenge(context, buildChallengeSet(context, null), false, null);
      return;
    }
    if (!Protocol.ACTION_POLL.equals(action)) {
      rechallenge(context, Protocol.DESC_ERR_MISSING_CREDENTIAL, "action=poll or action=resend is required");
      return;
    }
    String state = authSession.getAuthNote(MagicLinkConstants.MLC_STATE);
    if (MagicLinkConstants.STATE_CONFIRMED.equals(state) || "true".equals(authSession.getAuthNote(MagicLinkConstants.SESSION_CONFIRMED))) {
      clear(authSession);
      context.getEvent().detail(Details.CREDENTIAL_TYPE, CREDENTIAL_TYPE);
      context.success();
      return;
    }
    if (!MagicLinkConstants.STATE_PENDING.equals(state)) {
      rechallenge(context, Protocol.DESC_ERR_EXPIRED, "No sign-in link is pending; request a new one");
      return;
    }
    if (expired(authSession)) {
      authSession.setAuthNote(MagicLinkConstants.MLC_STATE, MagicLinkConstants.STATE_EXPIRED);
      rechallenge(context, Protocol.DESC_ERR_EXPIRED, "The sign-in link expired; request a new one");
      return;
    }
    challenge(context, buildChallengeSet(context, null), false, null);
  }

  // ---------------------------------------------------------------------------------------------

  /** Emails a fresh continuation link for this authentication session (keycloak-magic-link's token and template). */
  private void send(AuthenticationFlowContext context, AuthenticatorConfigModel config) {
    UserModel user = context.getUser();
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    int timeoutMinutes = timeoutMinutes(config);
    MagicLinkContinuationActionToken token =
        MagicLink.createExpandedActionToken(user, authSession.getClient().getClientId(), 60 * timeoutMinutes, authSession);
    String link = MagicLink.linkFromActionToken(context.getSession(), context.getRealm(), token);
    boolean sent = MagicLink.sendMagicLinkContinuationEmail(context.getSession(), user, link);
    if (!sent) log.warnf("native-magic-link: the email to user %s could not be sent", user.getId());
    long now = Time.currentTime();
    authSession.setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, user.getEmail());
    authSession.removeAuthNote(MagicLinkConstants.SESSION_CONFIRMED);
    authSession.setAuthNote(MagicLinkConstants.SESSION_INITIATED, "true");
    authSession.setAuthNote(
        MagicLinkConstants.SESSION_EXPIRATION,
        ZonedDateTime.ofInstant(Instant.ofEpochSecond(now + 60L * timeoutMinutes + 2), ZoneOffset.UTC).toString());
    authSession.setAuthNote(MagicLinkConstants.MLC_STATE, MagicLinkConstants.STATE_PENDING);
    authSession.setClientNote(MagicLinkConstants.AUTH_SESSION_EXP, String.valueOf(now + 60L * timeoutMinutes));
    authSession.setAuthNote(AUTH_NOTE_SENT_AT, String.valueOf(now));
  }

  private static boolean expired(AuthenticationSessionModel authSession) {
    String exp = authSession.getClientNote(MagicLinkConstants.AUTH_SESSION_EXP);
    return exp != null && Time.currentTime() > Long.parseLong(exp);
  }

  private static void clear(AuthenticationSessionModel authSession) {
    authSession.removeAuthNote(MagicLinkConstants.SESSION_INITIATED);
    authSession.removeAuthNote(MagicLinkConstants.SESSION_EXPIRATION);
    authSession.removeAuthNote(MagicLinkConstants.SESSION_CONFIRMED);
    authSession.removeAuthNote(MagicLinkConstants.MLC_STATE);
    authSession.removeAuthNote(AUTH_NOTE_SENT_AT);
  }

  static String mask(String email) {
    int at = email.indexOf('@');
    if (at <= 0) return "***";
    return email.charAt(0) + "***" + email.substring(at);
  }

  record Settings(int pollInterval, int cooldown) {}

  static Settings settings(AuthenticatorConfigModel config) {
    var c = config == null || config.getConfig() == null ? java.util.Map.<String, String>of() : config.getConfig();
    return new Settings(intOr(c.get(CONFIG_POLL_INTERVAL), DEFAULT_POLL_INTERVAL), intOr(c.get(CONFIG_RESEND_COOLDOWN), DEFAULT_RESEND_COOLDOWN));
  }

  static int timeoutMinutes(AuthenticatorConfigModel config) {
    String v = config == null || config.getConfig() == null ? null : config.getConfig().get(MagicLinkConstants.TIMEOUT);
    return intOr(v, DEFAULT_TIMEOUT_MINUTES);
  }

  private static int intOr(String v, int fallback) {
    if (v == null || v.isBlank()) return fallback;
    try {
      int n = Integer.parseInt(v.trim());
      return n > 0 ? n : fallback;
    } catch (NumberFormatException e) {
      return fallback;
    }
  }
}
