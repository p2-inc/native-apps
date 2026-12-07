package io.phasetwo.keycloak.nativeauth.captcha;

import io.phasetwo.keycloak.nativeauth.authenticators.AbstractNativeAuthenticatorFactory;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.EnvironmentDependentProviderFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

/**
 * Registers {@code native-captcha} ("Native: captcha"). Only when keycloak-bot-protection is
 * installed: without it the factory is unsupported and {@code captcha} is not advertised. With it,
 * {@code captcha} is advertised in a realm's metadata only when the realm's bot-protection vendor is
 * {@code altcha}, the one vendor the native profile serves.
 *
 * <p>This class must load without bot-protection on the classpath (Keycloak instantiates every
 * factory before asking {@link #isSupported}), so it names none of its types; the authenticator
 * does.
 */
public class NativeCaptchaAuthenticatorFactory extends AbstractNativeAuthenticatorFactory
    implements EnvironmentDependentProviderFactory {

  public static final String PROVIDER_ID = "native-captcha";

  /** bot-protection's realm attribute naming the vendor ({@code BotProtection.CONFIG_VENDOR}). */
  static final String REALM_ATTR_VENDOR = "_providerConfig.bot-protection.vendor";

  // The bot-protection execution settings that apply to ALTCHA (ExecutionConfig.MODE, .ACTION).
  static final String BP_MODE = "bp-mode";
  static final String BP_ACTION = "bp-action";

  // Like the browser CAPTCHA steps: required or disabled. As an alternative it would be skippable.
  private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
    AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED
  };

  private static final List<ProviderConfigProperty> CONFIG = config();

  private volatile NativeCaptchaAuthenticator singleton;

  private static List<ProviderConfigProperty> config() {
    return ProviderConfigurationBuilder.create()
            .property()
            .name(BP_MODE)
            .label("Mode")
            .helpText(
                "enforce refuses a failed puzzle; monitor lets the flow continue and records a FLAG (the bp.verdict"
                    + " note ext-condition-bot-risk reads). A missing or unusable ALTCHA configuration fails in both"
                    + " modes.")
            .type(ProviderConfigProperty.LIST_TYPE)
            .options("enforce", "monitor")
            .defaultValue("enforce")
            .add()
            .property()
            .name(BP_ACTION)
            .label("Action")
            .helpText("Action name signed into the puzzle and expected back. Default native-login.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(NativeCaptchaAuthenticator.DEFAULT_ACTION)
            .add()
            .property()
            .name(NativeCaptchaAuthenticator.CONFIG_MAX_PUZZLES)
            .label("Puzzles per flow")
            .helpText(
                "How many puzzles one login may be issued (the first and one per refused answer) before it ends"
                    + " with access_denied. Default 5.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(String.valueOf(NativeCaptchaAuthenticator.DEFAULT_MAX_PUZZLES))
            .add()
            .build();
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public ChallengeType challengeType() {
    return ChallengeType.CAPTCHA;
  }

  @Override
  public boolean advertisedFor(KeycloakSession session, RealmModel realm) {
    return realm != null && NativeCaptchaAuthenticator.VENDOR.equals(trim(realm.getAttribute(REALM_ATTR_VENDOR)));
  }

  @Override
  public Authenticator create(KeycloakSession session) {
    NativeCaptchaAuthenticator a = singleton;
    if (a == null) {
      a = new NativeCaptchaAuthenticator();
      singleton = a;
    }
    return a;
  }

  @Override
  public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
    return REQUIREMENT_CHOICES;
  }

  @Override
  public String getDisplayType() {
    return "Native: captcha";
  }

  @Override
  public String getReferenceCategory() {
    return NativeCaptchaAuthenticator.CREDENTIAL_TYPE;
  }

  @Override
  public String getHelpText() {
    return "The 'captcha' challenge of the native authentication profile: an ALTCHA proof of work issued and"
        + " verified by keycloak-bot-protection (realm vendor 'altcha'), bound to the login. Place first, before"
        + " the username step, as REQUIRED.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return CONFIG;
  }

  @Override
  public boolean isSupported(Config.Scope config) {
    try {
      Class.forName(
          "io.phasetwo.keycloak.botprotection.verifier.altcha.AltchaVerifier", false, getClass().getClassLoader());
      return true;
    } catch (ClassNotFoundException e) {
      return false;
    }
  }

  private static String trim(String s) {
    return s == null ? null : s.trim();
  }
}
