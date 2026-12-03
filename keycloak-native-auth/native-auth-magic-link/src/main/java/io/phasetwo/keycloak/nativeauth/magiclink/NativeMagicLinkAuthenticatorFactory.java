package io.phasetwo.keycloak.nativeauth.magiclink;

import io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants;
import io.phasetwo.keycloak.nativeauth.authenticators.AbstractNativeAuthenticatorFactory;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.EnvironmentDependentProviderFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

/**
 * Registers {@code native-magic-link} ("Native: magic link"). Only when keycloak-magic-link is
 * installed: without it the factory is unsupported and {@code magic_link} is not advertised.
 */
public class NativeMagicLinkAuthenticatorFactory extends AbstractNativeAuthenticatorFactory
    implements EnvironmentDependentProviderFactory {

  public static final String PROVIDER_ID = "native-magic-link";

  private static final NativeMagicLinkAuthenticator SINGLETON = new NativeMagicLinkAuthenticator();

  private static final List<ProviderConfigProperty> CONFIG =
      ProviderConfigurationBuilder.create()
          .property()
          .name(MagicLinkConstants.TIMEOUT)
          .label("Expiration time")
          .helpText("Minutes the emailed link stays valid (keycloak-magic-link's setting). Default 10.")
          .type(ProviderConfigProperty.STRING_TYPE)
          .defaultValue(String.valueOf(NativeMagicLinkAuthenticator.DEFAULT_TIMEOUT_MINUTES))
          .add()
          .property()
          .name(NativeMagicLinkAuthenticator.CONFIG_POLL_INTERVAL)
          .label("Poll interval")
          .helpText("Seconds between the client's polls while it waits for the link to be opened. Default 3.")
          .type(ProviderConfigProperty.STRING_TYPE)
          .defaultValue(String.valueOf(NativeMagicLinkAuthenticator.DEFAULT_POLL_INTERVAL))
          .add()
          .property()
          .name(NativeMagicLinkAuthenticator.CONFIG_RESEND_COOLDOWN)
          .label("Resend cooldown")
          .helpText("Seconds before another link can be requested. Default 30.")
          .type(ProviderConfigProperty.STRING_TYPE)
          .defaultValue(String.valueOf(NativeMagicLinkAuthenticator.DEFAULT_RESEND_COOLDOWN))
          .add()
          .build();

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public ChallengeType challengeType() {
    return ChallengeType.MAGIC_LINK;
  }

  @Override
  public Authenticator create(KeycloakSession session) {
    return SINGLETON;
  }

  @Override
  public String getDisplayType() {
    return "Native: magic link";
  }

  @Override
  public String getReferenceCategory() {
    return NativeMagicLinkAuthenticator.CREDENTIAL_TYPE;
  }

  @Override
  public String getHelpText() {
    return "The 'magic_link' challenge of the native authentication profile: emails keycloak-magic-link's"
        + " continuation link, and the app polls until it is opened. Place after a step that identifies"
        + " the user, usually as an ALTERNATIVE to the password.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return CONFIG;
  }

  @Override
  public boolean isSupported(Config.Scope config) {
    try {
      Class.forName("io.phasetwo.keycloak.magic.MagicLink", false, getClass().getClassLoader());
      return true;
    } catch (ClassNotFoundException e) {
      return false;
    }
  }
}
