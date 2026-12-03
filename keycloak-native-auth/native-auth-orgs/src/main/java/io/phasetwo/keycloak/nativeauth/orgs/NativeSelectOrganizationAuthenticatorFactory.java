package io.phasetwo.keycloak.nativeauth.orgs;

import io.phasetwo.keycloak.nativeauth.authenticators.AbstractNativeAuthenticatorFactory;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.EnvironmentDependentProviderFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

/**
 * Registers {@code native-select-org} ("Native: select organization"). Only when keycloak-orgs is
 * installed: without it the factory is unsupported and the type is not advertised (spec/03 §1.1).
 */
public class NativeSelectOrganizationAuthenticatorFactory extends AbstractNativeAuthenticatorFactory
    implements EnvironmentDependentProviderFactory {

  public static final String PROVIDER_ID = "native-select-org";

  private static final NativeSelectOrganizationAuthenticator SINGLETON = new NativeSelectOrganizationAuthenticator();

  // Like keycloak-orgs' ext-select-org: required or disabled.
  private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
    AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED
  };

  private static final List<ProviderConfigProperty> CONFIG =
      ProviderConfigurationBuilder.create()
          .property()
          .name(NativeSelectOrganizationAuthenticator.CONFIG_MATCH_BY_ORG_NAME)
          .label("Match account_hint by organization name")
          .helpText("Match account_hint against the organization's name instead of its id.")
          .type(ProviderConfigProperty.BOOLEAN_TYPE)
          .defaultValue("false")
          .add()
          .build();

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public ChallengeType challengeType() {
    return ChallengeType.ORGANIZATION_SELECT;
  }

  @Override
  public Authenticator create(KeycloakSession session) {
    return SINGLETON;
  }

  @Override
  public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
    return REQUIREMENT_CHOICES;
  }

  @Override
  public String getDisplayType() {
    return "Native: select organization";
  }

  @Override
  public String getReferenceCategory() {
    return "organization";
  }

  @Override
  public String getHelpText() {
    return "The 'organization_select' challenge of the native authentication profile, with the rules of"
        + " keycloak-orgs' 'Select Organization': account_hint picks the organization, prompt=select_account"
        + " asks the user, otherwise nothing happens. Place after the steps that identify the user.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return CONFIG;
  }

  @Override
  public boolean isSupported(Config.Scope config) {
    try {
      Class.forName("io.phasetwo.service.model.OrganizationProvider", false, getClass().getClassLoader());
      return true;
    } catch (ClassNotFoundException e) {
      return false;
    }
  }
}
