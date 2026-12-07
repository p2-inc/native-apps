package io.phasetwo.keycloak.nativeauth.core.spi;

import io.phasetwo.keycloak.nativeauth.core.model.ChallengeType;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/** Factory marker: lets the endpoint advertise {@code challenge_types_supported} from installed factories. */
public interface NativeAuthenticatorFactory extends AuthenticatorFactory {

  ChallengeType challengeType();

  /**
   * Whether the metadata of {@code realm} lists {@link #challengeType()} (spec/03 §1.1). Installed is
   * enough for most types; a type that also needs realm configuration (the captcha vendor, §4.22)
   * answers for the realm.
   */
  default boolean advertisedFor(KeycloakSession session, RealmModel realm) {
    return true;
  }
}
