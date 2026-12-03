package io.phasetwo.keycloak.nativeauth.orgs;

import io.phasetwo.keycloak.nativeauth.authenticators.NativeAuthenticatorBase;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeDescriptor;
import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import io.phasetwo.keycloak.nativeauth.core.model.Protocol;
import io.phasetwo.keycloak.nativeauth.core.spi.NativeRequestContext;
import io.phasetwo.service.model.OrganizationModel;
import io.phasetwo.service.model.OrganizationProvider;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.events.Errors;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * {@code native-select-org} (spec/03 §4.20): the native variant of keycloak-orgs' {@code
 * ext-select-org}, with the same rules. With {@code account_hint} the hinted organization becomes the
 * active one, or the login fails when the user is not a member. With {@code prompt=select_account}
 * (or after an identity-provider login) the user picks one: a single organization is chosen without
 * asking, none fails the login. Otherwise nothing happens. The choice is keycloak-orgs' {@code
 * org.ro.active} user attribute, which its active-organization token mapper and API read, so browser
 * and native logins share it.
 */
public class NativeSelectOrganizationAuthenticator extends NativeAuthenticatorBase {

  /** keycloak-orgs' {@code Orgs.ACTIVE_ORGANIZATION}. */
  static final String ACTIVE_ORGANIZATION = "org.ro.active";

  /** keycloak-orgs' {@code ActiveOrganizationAuthenticatorFactory.CONFIG_MATCH_BY_ORG_NAME}. */
  static final String CONFIG_MATCH_BY_ORG_NAME = "match_by_org_name";

  static final String ACCOUNT_HINT_NOTE = NativeRequestContext.CLIENT_NOTE_REQUEST_PARAM_PREFIX + Protocol.ACCOUNT_HINT;

  private static final String POST_BROKER_FLOW = "post-broker-login";

  @Override
  public ChallengeType challengeType() {
    return ChallengeType.ORGANIZATION_SELECT;
  }

  @Override
  public boolean requiresUser() {
    return true;
  }

  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return true;
  }

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    if (!NativeRequestContext.isNative(context)) {
      log.warnf("native-select-org used outside a native authentication session; marking attempted");
      context.attempted();
      return;
    }
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    String hint = authSession.getClientNote(ACCOUNT_HINT_NOTE);
    if (hint != null && !hint.isBlank()) {
      boolean byName = matchByName(context.getAuthenticatorConfig());
      organizations(context).stream()
          .filter(o -> byName ? hint.equals(o.getName()) : hint.equals(o.getId()))
          .findFirst()
          .ifPresentOrElse(
              o -> select(context, o),
              () -> deny(context, "account_hint does not name one of the user's organizations"));
      return;
    }
    if (!selectAccount(authSession)) {
      context.success();
      return;
    }
    List<OrganizationModel> organizations = organizations(context);
    if (organizations.isEmpty()) {
      deny(context, "The user is not a member of any organization");
    } else if (organizations.size() == 1) {
      select(context, organizations.get(0));
    } else {
      challenge(context, buildChallengeSet(context, null), false, null);
    }
  }

  @Override
  public ChallengeDescriptor describe(AuthenticationFlowContext context, AuthenticationExecutionModel execution) {
    List<Map<String, String>> entries = new ArrayList<>();
    for (OrganizationModel o : organizations(context)) {
      Map<String, String> entry = new LinkedHashMap<>();
      entry.put("id", o.getId());
      entry.put("name", o.getName());
      if (o.getDisplayName() != null && !o.getDisplayName().isBlank()) entry.put("display_name", o.getDisplayName());
      entries.add(entry);
    }
    ChallengeDescriptor d =
        new ChallengeDescriptor(ChallengeType.ORGANIZATION_SELECT).setLabel("Choose an organization").param("organizations", entries);
    activeId(context).ifPresent(id -> d.param("active_id", id));
    return d;
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    UserModel user = context.getUser();
    if (!checkUserEnabled(context, user)) {
      return;
    }
    String id = param(context, Protocol.ORGANIZATION_ID);
    if (id == null || id.isEmpty()) {
      rechallenge(context, Protocol.DESC_ERR_MISSING_CREDENTIAL, "organization_id is required");
      return;
    }
    Optional<OrganizationModel> chosen = organizations(context).stream().filter(o -> id.equals(o.getId())).findFirst();
    if (chosen.isEmpty()) {
      rechallenge(context, Protocol.DESC_ERR_INVALID_ORGANIZATION, "Not one of the user's organizations");
      return;
    }
    select(context, chosen.get());
  }

  // ---------------------------------------------------------------------------------------------

  private static List<OrganizationModel> organizations(AuthenticationFlowContext context) {
    OrganizationProvider provider = context.getSession().getProvider(OrganizationProvider.class);
    return provider.getUserOrganizationsStream(context.getRealm(), context.getUser()).toList();
  }

  /** The active organization when it is still one of the user's. */
  private static Optional<String> activeId(AuthenticationFlowContext context) {
    String id = context.getUser().getFirstAttribute(ACTIVE_ORGANIZATION);
    if (id == null) return Optional.empty();
    return organizations(context).stream().map(OrganizationModel::getId).filter(id::equals).findFirst();
  }

  private static boolean selectAccount(AuthenticationSessionModel authSession) {
    String prompt = authSession.getClientNote(OIDCLoginProtocol.PROMPT_PARAM);
    if (prompt != null && prompt.contains(OIDCLoginProtocol.PROMPT_VALUE_SELECT_ACCOUNT)) return true;
    return POST_BROKER_FLOW.equals(authSession.getAuthNote(AuthenticationProcessor.CURRENT_FLOW_PATH));
  }

  private static boolean matchByName(AuthenticatorConfigModel config) {
    return config != null && config.getConfig() != null && Boolean.parseBoolean(config.getConfig().getOrDefault(CONFIG_MATCH_BY_ORG_NAME, "false"));
  }

  private void select(AuthenticationFlowContext context, OrganizationModel organization) {
    context.getUser().setAttribute(ACTIVE_ORGANIZATION, List.of(organization.getId()));
    context.getEvent().detail("org_id", organization.getId());
    context.success();
  }

  private void deny(AuthenticationFlowContext context, String reason) {
    log.debugf("native-select-org: %s (user %s)", reason, context.getUser().getUsername());
    context.getSession().setAttribute(NativeRequestContext.SESSION_ATTR_FAILURE_DESCRIPTION, reason);
    context.getEvent().user(context.getUser()).detail("reason", reason);
    context.failure(AuthenticationFlowError.ACCESS_DENIED);
  }
}
