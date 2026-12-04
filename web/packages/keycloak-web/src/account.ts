import { NativeAuthError, NativeAuthErrorCode } from './errors';
import { arr, asObject, bool, num, str, strings, type JsonObject, type JsonValue } from './json';
import type { KeycloakWeb } from './keycloakWeb';
import { responseJson, type HttpResponse } from './transport';

/**
 * Keycloak's account REST API (`/realms/{realm}/account`) for the signed-in user, the API the
 * account console uses: profile, credentials, sessions and devices, linked accounts (spec/22 phase
 * 4). It is not versioned by Keycloak; the SDK is tested against every supported Keycloak version.
 * The token needs the `account` audience and the `manage-account` role (Keycloak's defaults), and
 * the app's origin must be one of the client's Web Origins.
 */
export class AccountClient {
  constructor(private readonly kc: KeycloakWeb) {}

  private url(path: string): string {
    return `${this.kc.issuer}/account${path}`;
  }

  /** The user's profile with the user-profile metadata (which attributes, labels, read-only, validators). */
  async profile(): Promise<AccountProfile> {
    const json = await this.json('GET', '/?userProfileMetadata=true');
    return parseProfile(json);
  }

  /**
   * Saves the profile. Keycloak validates it with the user profile; a refusal throws a
   * {@link ProfileError} (`invalid_profile`) with the messages per attribute.
   */
  async updateProfile(profile: { username?: string; email?: string; firstName?: string; lastName?: string; attributes?: Record<string, string[]> }): Promise<void> {
    const response = await this.send('POST', '/', JSON.stringify(profile));
    if (response.status === 204 || response.status === 200) return;
    const json = asObject(responseJson(response));
    const errors = arr(json?.errors).length > 0 ? arr(json?.errors) : json === undefined ? [] : [json];
    const fieldErrors: Record<string, KeycloakMessage[]> = {};
    for (const e of errors) {
      const o = asObject(e);
      const field = str(o?.field) ?? '';
      const key = str(o?.errorMessage) ?? 'error-invalid-value';
      const list = (fieldErrors[field] ??= []);
      // Keycloak repeats the first error at the top level and in `errors`.
      if (!list.some((m) => m.key === key)) list.push({ key, params: strings(o?.params) });
    }
    throw new ProfileError(response.status, fieldErrors);
  }

  /** Credential types with the user's credentials of each (password, OTP, passkeys, recovery codes, …). */
  async credentials(): Promise<CredentialType[]> {
    const json = await this.json('GET', '/credentials');
    return arr(json).flatMap((entry) => {
      const o = asObject(entry);
      const type = str(o?.type);
      if (o === undefined || type === undefined) return [];
      return [
        {
          type,
          category: str(o.category),
          displayName: str(o.displayName) ?? type,
          helpText: str(o.helptext),
          createAction: str(o.createAction),
          updateAction: str(o.updateAction),
          removeable: bool(o.removeable) ?? false,
          credentials: arr(o.userCredentialMetadatas).flatMap((m) => {
            const c = asObject(asObject(m)?.credential);
            const id = str(c?.id);
            if (c === undefined || id === undefined) return [];
            return [{ id, type: str(c.type) ?? type, userLabel: str(c.userLabel), createdDate: num(c.createdDate) }];
          }),
        },
      ];
    });
  }

  /** Removes one credential. Keycloak does not ask for a recent login here; `<Credentials>` does. */
  async removeCredential(id: string): Promise<void> {
    await this.expectNoContent('DELETE', `/credentials/${encodeURIComponent(id)}`);
  }

  /** Renames one credential (the label shown in lists). */
  async renameCredential(id: string, label: string): Promise<void> {
    await this.expectNoContent('PUT', `/credentials/${encodeURIComponent(id)}/label`, JSON.stringify(label));
  }

  /** Devices with their sessions; the current one has `current: true`. */
  async devices(): Promise<Device[]> {
    const json = await this.json('GET', '/sessions/devices');
    return arr(json).flatMap((entry) => {
      const o = asObject(entry);
      if (o === undefined) return [];
      return [
        {
          id: str(o.id) ?? '',
          os: str(o.os),
          osVersion: str(o.osVersion),
          browser: str(o.browser),
          device: str(o.device),
          mobile: bool(o.mobile) ?? false,
          current: bool(o.current) ?? false,
          lastAccess: epochSeconds(o.lastAccess),
          sessions: arr(o.sessions).flatMap((s) => {
            const so = asObject(s);
            const id = str(so?.id);
            if (so === undefined || id === undefined) return [];
            return [
              {
                id,
                ipAddress: str(so.ipAddress),
                browser: str(so.browser),
                started: epochSeconds(so.started),
                lastAccess: epochSeconds(so.lastAccess),
                expires: epochSeconds(so.expires),
                current: bool(so.current) ?? false,
                clients: arr(so.clients).flatMap((c) => {
                  const co = asObject(c);
                  const clientId = str(co?.clientId);
                  return clientId === undefined ? [] : [{ clientId, clientName: str(co?.clientName) }];
                }),
              },
            ];
          }),
        },
      ];
    });
  }

  /** Signs one session out (another device or browser). */
  async signOutSession(id: string): Promise<void> {
    await this.expectNoContent('DELETE', `/sessions/${encodeURIComponent(id)}`);
  }

  /** Signs out every session but this one. */
  async signOutOtherSessions(): Promise<void> {
    await this.expectNoContent('DELETE', '/sessions?current=false');
  }

  /** Identity providers the user can link or has linked. */
  async linkedAccounts(): Promise<LinkedAccount[]> {
    const json = await this.json('GET', '/linked-accounts');
    return arr(json).flatMap((entry) => {
      const o = asObject(entry);
      const providerAlias = str(o?.providerAlias);
      if (o === undefined || providerAlias === undefined) return [];
      return [
        {
          providerAlias,
          providerName: str(o.providerName) ?? providerAlias,
          displayName: str(o.displayName) ?? providerAlias,
          connected: bool(o.connected) ?? false,
          social: bool(o.social) ?? false,
          linkedUsername: str(o.linkedUsername),
        },
      ];
    });
  }

  /** Unlinks an identity provider. */
  async unlinkAccount(providerAlias: string): Promise<void> {
    await this.expectNoContent('DELETE', `/linked-accounts/${encodeURIComponent(providerAlias)}`);
  }

  // ---

  private async send(method: string, path: string, body?: string): Promise<HttpResponse> {
    const url = this.url(path);
    const send = async () => {
      const headers: Record<string, string> = {
        Accept: 'application/json',
        ...(await this.kc.resourceRequestHeaders(method, url)),
      };
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      return this.kc.transport.send({ method, url, headers, ...(body !== undefined ? { body } : {}) });
    };
    let response = await send();
    if (response.status === 401) {
      // An expired or revoked access token: refresh once and retry.
      const current = this.kc.credentialsManager().snapshot;
      if (current !== undefined) {
        await this.kc.credentialsManager().store({ ...current, expiresAt: 0 });
        response = await send();
      }
    }
    return response;
  }

  private async json(method: string, path: string): Promise<JsonValue | undefined> {
    const response = await this.send(method, path);
    if (response.status !== 200) throw accountError(response);
    return responseJson(response);
  }

  private async expectNoContent(method: string, path: string, body?: string): Promise<void> {
    const response = await this.send(method, path, body);
    if (response.status < 200 || response.status > 299) throw accountError(response);
  }
}

/** A Keycloak message key with its parameters; resolve it with `keycloakMessage`. */
export interface KeycloakMessage {
  key: string;
  params: string[];
}

/** The account API refused a profile: the messages per attribute (`''` for the whole form). */
export class ProfileError extends NativeAuthError {
  constructor(
    statusCode: number,
    readonly fieldErrors: Record<string, KeycloakMessage[]>
  ) {
    super('invalid_profile', 'The profile was refused', { statusCode });
    this.name = 'ProfileError';
  }
}

function accountError(response: HttpResponse): NativeAuthError {
  if (response.status === 401) return NativeAuthError.fromResponse(response, NativeAuthErrorCode.invalidToken);
  if (response.status === 403) return NativeAuthError.fromResponse(response, NativeAuthErrorCode.accessDenied);
  return NativeAuthError.fromResponse(response);
}

function epochSeconds(value: unknown): number | undefined {
  const n = num(value);
  return n === undefined ? undefined : Math.round(n * 1000);
}

export interface ProfileAttributeMetadata {
  name: string;
  displayName: string;
  required: boolean;
  readOnly: boolean;
  multivalued: boolean;
  group?: string;
  inputType?: string;
  options: string[];
  validators: JsonObject;
}

export interface AccountProfile {
  id?: string;
  username?: string;
  email?: string;
  emailVerified: boolean;
  firstName?: string;
  lastName?: string;
  attributes: Record<string, string[]>;
  /** In display order; labels as the realm defines them (`${firstName}` is resolved by the widgets' strings). */
  metadata: ProfileAttributeMetadata[];
}

export function parseProfile(json: JsonValue | undefined): AccountProfile {
  const o = asObject(json) ?? {};
  const attributes: Record<string, string[]> = {};
  for (const [name, values] of Object.entries(asObject(o.attributes) ?? {})) attributes[name] = strings(values);
  const metadata = asObject(o.userProfileMetadata);
  return {
    id: str(o.id),
    username: str(o.username),
    email: str(o.email),
    emailVerified: bool(o.emailVerified) ?? false,
    firstName: str(o.firstName),
    lastName: str(o.lastName),
    attributes,
    metadata: arr(metadata?.attributes).flatMap((a) => {
      const m = asObject(a);
      const name = str(m?.name);
      if (m === undefined || name === undefined) return [];
      const annotations = asObject(m.annotations) ?? {};
      const validators = asObject(m.validators) ?? {};
      return [
        {
          name,
          displayName: str(m.displayName) ?? name,
          required: bool(m.required) ?? false,
          readOnly: bool(m.readOnly) ?? false,
          multivalued: bool(m.multivalued) ?? false,
          group: str(m.group),
          inputType: str(annotations.inputType),
          options: strings(asObject(validators.options)?.options),
          validators,
        },
      ];
    }),
  };
}

export interface CredentialType {
  type: string;
  category?: string;
  displayName: string;
  helpText?: string;
  /** The required action that adds one (`webauthn-register-passwordless`, `CONFIGURE_TOTP`, …). */
  createAction?: string;
  /** The required action that changes it (`UPDATE_PASSWORD`). */
  updateAction?: string;
  removeable: boolean;
  credentials: { id: string; type: string; userLabel?: string; createdDate?: number }[];
}

export interface Device {
  id: string;
  os?: string;
  osVersion?: string;
  browser?: string;
  device?: string;
  mobile: boolean;
  current: boolean;
  /** Epoch milliseconds. */
  lastAccess?: number;
  sessions: {
    id: string;
    ipAddress?: string;
    browser?: string;
    started?: number;
    lastAccess?: number;
    expires?: number;
    current: boolean;
    clients: { clientId: string; clientName?: string }[];
  }[];
}

export interface LinkedAccount {
  providerAlias: string;
  providerName: string;
  displayName: string;
  connected: boolean;
  social: boolean;
  linkedUsername?: string;
}


/** One organization of the signed-in user (keycloak-orgs). */
export interface Organization {
  id: string;
  name: string;
  displayName?: string;
  url?: string;
  /** The user's organization roles. */
  roles: string[];
  attributes: Record<string, string[]>;
}

/**
 * The signed-in user's organizations through Phase Two's keycloak-orgs extension: list them, read and
 * switch the active one. Switching changes the `active_organization` claim from the next token on;
 * the client refreshes right away so the new claim is in use.
 */
export class OrganizationsClient {
  constructor(private readonly kc: KeycloakWeb) {}

  /** The user's organizations (`GET /orgs/me`). */
  async mine(): Promise<Organization[]> {
    const response = await this.send('GET', `${this.kc.issuer}/orgs/me`);
    if (response.status !== 200) throw accountError(response);
    const o = asObject(responseJson(response)) ?? {};
    return Object.entries(o).flatMap(([id, value]) => {
      const org = asObject(value);
      if (org === undefined) return [];
      const attributes: Record<string, string[]> = {};
      for (const [k, v] of Object.entries(asObject(org.attributes) ?? {})) attributes[k] = strings(v);
      return [{ id, name: str(org.name) ?? id, displayName: str(org.displayName), url: str(org.url), roles: strings(org.roles), attributes }];
    });
  }

  /** The active organization's id, `undefined` when there is none (`GET /users/active-organization`). */
  async activeId(): Promise<string | undefined> {
    const response = await this.send('GET', `${this.kc.issuer}/users/active-organization`);
    if (response.status === 204) return undefined;
    if (response.status !== 200) throw accountError(response);
    return str(asObject(responseJson(response))?.id);
  }

  /**
   * Makes `id` the active organization and refreshes the tokens so the claim follows. Sends
   * `tokens=false`, so keycloak-orgs 0.203 and later only switch and answer 204. Older versions
   * ignore the parameter and answer with a token set of their own (a separate session); the client
   * never uses it and revokes its refresh token, best effort.
   */
  async switchTo(id: string): Promise<void> {
    const response = await this.send('PUT', `${this.kc.issuer}/users/switch-organization?tokens=false`, JSON.stringify({ id }));
    if (response.status < 200 || response.status > 299) throw accountError(response);
    const issued = str(asObject(responseJson(response))?.refresh_token);
    if (issued !== undefined) {
      try {
        // Not DPoP-bound: revoked as a public client, without a proof.
        await this.kc.tokens.revoke(issued, 'refresh_token', false);
      } catch {
        // The switch succeeded; a failed revoke leaves a session that expires on its own.
      }
    }
    const manager = this.kc.credentialsManager();
    const current = manager.snapshot;
    if (current !== undefined) {
      await manager.store({ ...current, expiresAt: 0 });
      await manager.credentials();
    }
  }

  private async send(method: string, url: string, body?: string): Promise<HttpResponse> {
    const headers: Record<string, string> = { Accept: 'application/json', ...(await this.kc.resourceRequestHeaders(method, url)) };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    return this.kc.transport.send({ method, url, headers, ...(body !== undefined ? { body } : {}) });
  }
}
