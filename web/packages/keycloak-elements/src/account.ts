import { html, nothing, type TemplateResult } from 'lit';
import { ifDefined } from 'lit/directives/if-defined.js';
import { live } from 'lit/directives/live.js';
import {
  attributeAutocomplete,
  attributeInputType,
  describeError,
  deviceName,
  errorMessage,
  fieldMessage,
  formatDateTime,
  isSingleCredentialType,
  keycloakMessage,
  NativeAuthError,
  organizationsUnavailable,
  PASSKEY_CREDENTIAL_TYPES,
  profileFieldKind,
  profileUpdate,
  profileValues,
  ProfileError,
  sessionEntries,
  visibleCredentialTypes,
  type AccountProfile,
  type CredentialType,
  type KeycloakMessage,
  type KeycloakWeb,
  type LoginResult,
  type Organization,
  type ProfileAttributeMetadata,
  type Device,
} from '@p2-inc/keycloak-web';
import { KcElement } from './base';
import { field } from './challenges';

/*
 * Account widgets (spec/22 phase 4) on Keycloak's account REST API (and keycloak-orgs for
 * organizations), the counterparts of the React `<Profile>`, `<Credentials>`, `<Sessions>` and
 * `<OrganizationSwitcher>`, with the same markup. They render nothing while nobody is signed in.
 */

/** What an account widget loads while signed in, reloaded on sign-in and on demand. */
abstract class KcAccountElement<T> extends KcElement {
  static override properties = {
    ...KcElement.properties,
    formatDate: { attribute: false },
  };

  /** Formats dates (epoch milliseconds). Default: the browser's locale, date and time. */
  declare formatDate: ((epochMillis: number) => string) | undefined;

  protected data: T | undefined;
  protected error: unknown;
  protected loading = true;
  private generation = 0;
  private loadedFor: KeycloakWeb | undefined;

  protected abstract load(kc: KeycloakWeb): Promise<T>;

  /** Reloads the data. */
  reload(): void {
    const kc = this.instance;
    if (kc === undefined || !this.isAuthenticated) return;
    const generation = ++this.generation;
    this.loadedFor = kc;
    this.loading = true;
    this.requestUpdate();
    this.load(kc).then(
      (data) => {
        if (generation !== this.generation) return;
        this.data = data;
        this.error = undefined;
        this.loading = false;
        this.requestUpdate();
      },
      (error: unknown) => {
        if (generation !== this.generation) return;
        this.error = error;
        this.loading = false;
        this.requestUpdate();
      }
    );
  }

  override connectedCallback(): void {
    super.connectedCallback();
    if (this.isAuthenticated && this.loadedFor !== this.instance) this.reload();
  }

  protected override authChanged(): void {
    if (!this.isConnected) return;
    if (this.isAuthenticated) {
      this.reload();
    } else {
      this.generation++;
      this.data = undefined;
      this.error = undefined;
      this.loadedFor = undefined;
    }
  }

  protected override instanceChanged(): void {
    if (this.isConnected && this.isAuthenticated && this.loadedFor !== this.instance) this.reload();
  }

  protected get dateFormatter(): (epochMillis: number) => string {
    return this.formatDate ?? formatDateTime;
  }

  /** The widget's root with its heading, the load error with "Try again", and "Loading…". */
  protected frame(widget: string, heading: string | null, body: unknown): TemplateResult {
    const strings = this.text;
    return html`<section data-kc-root="" data-kc-theme=${ifDefined(this.themeAttribute)} data-kc-widget=${widget} aria-busy=${this.loading ? 'true' : 'false'}>
      ${heading !== null ? html`<div data-kc-part="header"><h2 data-kc-part="title">${heading}</h2></div>` : nothing}
      ${this.error !== undefined
        ? html`<div data-kc-part="message" role="alert">
            <p>${describeError(strings, this.error)}</p>
            <button data-kc-part="secondary" type="button" @click=${() => this.reload()}>${strings.retry}</button>
          </div>`
        : nothing}
      ${this.loading && this.error === undefined ? html`<p data-kc-part="status">${strings.loading}</p>` : nothing} ${body}
    </section>`;
  }
}

function errorLine(text: string | undefined): TemplateResult | typeof nothing {
  return text ? html`<p data-kc-part="error" role="alert">${text}</p>` : nothing;
}

// ---------------------------------------------------------------------------------------------
// <kc-profile>

/**
 * `<kc-profile>`: the user's profile as the realm's declarative user profile defines it (labels,
 * required and read-only attributes, select options). Keycloak validates on save; its errors appear
 * under their fields. Fires `kc-saved` (`detail`: the profile as read back).
 */
export class KcProfile extends KcAccountElement<AccountProfile> {
  /** The profile as last saved (read back after a save), else as loaded. */
  private saved: AccountProfile | undefined;
  /** What the user changed since, on top of it. */
  private edits: Record<string, string[]> = {};
  private errors: Record<string, KeycloakMessage[]> = {};
  private status: 'idle' | 'saving' | 'saved' = 'idle';
  private saveError: unknown;

  protected override load(kc: KeycloakWeb): Promise<AccountProfile> {
    this.saved = undefined;
    this.edits = {};
    return kc.account().profile();
  }

  private get profile(): AccountProfile | undefined {
    return this.saved ?? this.data;
  }

  private async save(): Promise<void> {
    const kc = this.instance;
    const profile = this.profile;
    if (kc === undefined || profile === undefined) return;
    this.status = 'saving';
    this.errors = {};
    this.saveError = undefined;
    this.requestUpdate();
    try {
      await kc.account().updateProfile(profileUpdate(profile, { ...profileValues(profile), ...this.edits }));
      const reread = await kc.account().profile();
      this.saved = reread;
      this.edits = {};
      this.status = 'saved';
      this.emit('kc-saved', reread);
    } catch (error) {
      this.status = 'idle';
      if (error instanceof ProfileError) this.errors = error.fieldErrors;
      else this.saveError = error;
    }
    this.requestUpdate();
  }

  protected override render(): TemplateResult | typeof nothing {
    if (!this.isAuthenticated) return nothing;
    const strings = this.text;
    const profile = this.profile;
    const values = { ...(profile === undefined ? {} : profileValues(profile)), ...this.edits };
    const formError = fieldMessage(strings, this.errors['']);
    const body =
      profile === undefined
        ? nothing
        : html`<form
            data-kc-part="form"
            novalidate
            @submit=${(e: Event) => {
              e.preventDefault();
              void this.save();
            }}
          >
            ${profile.metadata.map((m) => this.renderField(m, values[m.name] ?? []))} ${errorLine(formError)}
            ${this.saveError !== undefined ? errorLine(describeError(strings, this.saveError)) : nothing}
            ${Object.keys(this.errors).length > 0 && !formError
              ? html`<p data-kc-part="message" role="alert">${errorMessage(strings, 'invalid_profile')}</p>`
              : nothing}
            <button data-kc-part="submit" type="submit" ?disabled=${this.status === 'saving'}>${strings.save}</button>
            ${this.status === 'saved' ? html`<p data-kc-part="status" role="status">${strings.saved}</p>` : nothing}
          </form>`;
    return this.frame('profile', this.heading ?? strings.profileTitle, body);
  }

  private renderField(m: ProfileAttributeMetadata, values: string[]): TemplateResult {
    const strings = this.text;
    const label = keycloakMessage(strings, m.displayName);
    const error = fieldMessage(strings, this.errors[m.name]);
    const disabled = this.status === 'saving' || m.readOnly;
    const single = values[0] ?? '';
    const change = (next: string[]) => {
      this.status = 'idle';
      this.edits = { ...this.edits, [m.name]: next };
      this.requestUpdate();
    };
    const fromSingle = (v: string) => change(v === '' ? [] : [v]);
    const kind = profileFieldKind(m);
    if (kind === 'input') {
      return field(
        { value: () => single, setValue: () => {}, id: (n) => this.id_(n) },
        {
          label,
          name: m.name,
          type: attributeInputType(m.inputType, m.name),
          value: single,
          onInput: fromSingle,
          autocomplete: attributeAutocomplete(m.name),
          disabled,
          error,
        }
      );
    }
    const id = this.id_(m.name);
    const control =
      kind === 'textarea'
        ? html`<textarea
            data-kc-part="input"
            id=${id}
            name=${m.name}
            ?disabled=${disabled}
            ?required=${m.required}
            aria-invalid=${ifDefined(error ? 'true' : undefined)}
            aria-describedby=${ifDefined(error ? `${id}-error` : undefined)}
            .value=${live(single)}
            @input=${(e: Event) => fromSingle((e.target as HTMLTextAreaElement).value)}
          ></textarea>`
        : html`<select
            data-kc-part="input"
            id=${id}
            name=${m.name}
            ?multiple=${kind === 'multiselect'}
            ?disabled=${disabled}
            ?required=${m.required}
            aria-invalid=${ifDefined(error ? 'true' : undefined)}
            aria-describedby=${ifDefined(error ? `${id}-error` : undefined)}
            @change=${(e: Event) => {
              const select = e.target as HTMLSelectElement;
              if (kind === 'multiselect') change([...select.selectedOptions].map((o) => o.value));
              else fromSingle(select.value);
            }}
          >
            ${kind === 'select' && !m.required ? html`<option value="" ?selected=${single === ''}></option>` : nothing}
            ${m.options.map((o) => html`<option value=${o} ?selected=${values.includes(o)}>${o}</option>`)}
          </select>`;
    return html`<div data-kc-part="field" data-kc-field=${m.name} data-invalid=${ifDefined(error ? '' : undefined)}>
      <label data-kc-part="label" for=${id}>${label}</label>
      ${control} ${error ? html`<p data-kc-part="error" id=${`${id}-error`} role="alert">${error}</p>` : nothing}
    </div>`;
  }
}

// ---------------------------------------------------------------------------------------------
// <kc-credentials>

type CredentialTask =
  | { kind: 'remove'; id: string; name: string }
  | { kind: 'rename'; id: string; label: string }
  | { kind: 'action'; alias: string; title: string }
  | { kind: 'passkey' };

/**
 * `<kc-credentials>`: how the user signs in (password, authenticator apps, passkeys, recovery
 * codes…) with add, change, rename and remove. A passkey is added with the browser's passkey dialog;
 * other types run their required action in place. Removing asks to confirm and, when the sign-in is
 * older than `max-auth-age` seconds (default 300), asks the user to confirm it's them first; so does
 * adding a passkey when Keycloak asks for a recent sign-in. Fires `kc-changed` after any change.
 */
export class KcCredentials extends KcAccountElement<CredentialType[]> {
  static override properties = {
    ...KcAccountElement.properties,
    maxAuthAge: { type: Number, attribute: 'max-auth-age' },
    hiddenTypes: { attribute: 'hidden-types', converter: (v: string | null) => (v ?? '').split(/[\s,]+/).filter(Boolean) },
    passkeyLabel: { type: String, attribute: 'passkey-label' },
  };

  /** Seconds since sign-in after which removing a credential first asks the user to confirm it's them. */
  declare maxAuthAge: number;
  /** Credential types to leave out (`hidden-types="password otp"`). */
  declare hiddenTypes: string[];
  /** The label of a passkey added here. Default: none (Keycloak names it after the authenticator). */
  declare passkeyLabel: string | undefined;

  private task: CredentialTask | undefined;
  private confirming = false;
  private stepUp = false;
  private busy = false;
  private taskError: unknown;

  constructor() {
    super();
    this.maxAuthAge = 300;
    this.hiddenTypes = [];
  }

  protected override load(kc: KeycloakWeb): Promise<CredentialType[]> {
    return kc.account().credentials();
  }

  private set(changes: { task?: CredentialTask | undefined; confirming?: boolean; stepUp?: boolean; busy?: boolean; taskError?: unknown }): void {
    Object.assign(this, changes);
    this.requestUpdate();
  }

  private finish(changed: boolean): void {
    this.set({ task: undefined, confirming: false, stepUp: false });
    if (changed) {
      this.reload();
      this.emit('kc-changed', undefined);
    }
  }

  private async run(task: CredentialTask): Promise<void> {
    const kc = this.instance;
    if (kc === undefined) return;
    this.set({ busy: true, taskError: undefined });
    try {
      if (task.kind === 'remove') await kc.account().removeCredential(task.id);
      if (task.kind === 'rename') await kc.account().renameCredential(task.id, task.label);
      if (task.kind === 'passkey') await kc.registerNewPasskey(this.passkeyLabel);
      this.finish(true);
    } catch (error) {
      if (task.kind === 'passkey' && error instanceof NativeAuthError && error.code === 'insufficient_authorization') {
        // The sign-in is older than the realm allows for adding a passkey: confirm it's you, then retry.
        this.set({ task, stepUp: true });
      } else if (!(error instanceof NativeAuthError && error.code === 'passkey_cancelled')) {
        this.set({ taskError: error });
      }
    } finally {
      this.set({ busy: false });
    }
  }

  private confirmRemove(task: Extract<CredentialTask, { kind: 'remove' }>): void {
    const age = this.instance?.authenticationAge();
    if (age === undefined || age > this.maxAuthAge) this.set({ stepUp: true });
    else void this.run(task);
  }

  protected override render(): TemplateResult | typeof nothing {
    if (!this.isAuthenticated) return nothing;
    const strings = this.text;
    const task = this.task;
    const root = (body: TemplateResult) =>
      html`<section data-kc-root="" data-kc-theme=${ifDefined(this.themeAttribute)} data-kc-widget="credentials">${body}</section>`;

    if (task?.kind === 'action') {
      return root(html`<kc-required-action
        unstyled
        .kc=${this.instance}
        .strings=${this.strings}
        alias=${task.alias}
        heading=${task.title}
        @kc-result=${(e: CustomEvent<LoginResult>) => {
          e.stopPropagation();
          const r = e.detail;
          this.finish(r.kind === 'authorized' && r.kcActionStatus === 'success');
        }}
      ></kc-required-action>`);
    }
    if (this.stepUp && (task?.kind === 'remove' || task?.kind === 'passkey')) {
      return root(html`<kc-step-up
        unstyled
        max-age="0"
        .kc=${this.instance}
        .strings=${this.strings}
        heading=${strings.confirmItsYou}
        @kc-result=${(e: CustomEvent<LoginResult>) => {
          e.stopPropagation();
          this.set({ stepUp: false });
          if (e.detail.kind === 'authorized') void this.run(task);
          else this.finish(false);
        }}
      ></kc-step-up>`);
    }

    const types = visibleCredentialTypes(this.data ?? [], this.hiddenTypes);
    return this.frame(
      'credentials',
      this.heading ?? strings.credentialsTitle,
      html`${this.taskError !== undefined ? errorLine(describeError(strings, this.taskError)) : nothing} ${types.map((t) => this.renderType(t))}`
    );
  }

  private renderType(type: CredentialType): TemplateResult {
    const strings = this.text;
    const task = this.task;
    const typeName = keycloakMessage(strings, type.displayName);
    const single = isSingleCredentialType(type);
    const action = (alias: string) =>
      PASSKEY_CREDENTIAL_TYPES.has(type.type) ? void this.run({ kind: 'passkey' }) : this.set({ task: { kind: 'action', alias, title: typeName } });
    // Read at click time: the label typed just before may not have rendered yet.
    const onConfirm = () => {
      const current = this.task;
      if (current?.kind === 'remove') this.confirmRemove(current);
      else if (current?.kind === 'rename') void this.run(current);
    };
    const cancel = html`<button data-kc-part="cancel" type="button" @click=${() => this.finish(false)}>${strings.cancel}</button>`;
    return html`<div data-kc-part="credential-type" data-kc-credential-type=${type.type}>
      <h3 data-kc-part="subtitle">${typeName}</h3>
      ${type.helpText ? html`<p data-kc-part="description">${keycloakMessage(strings, type.helpText)}</p>` : nothing}
      <ul data-kc-part="list">
        ${type.credentials.map((c) => {
          const name = c.userLabel || typeName;
          const renaming = task?.kind === 'rename' && task.id === c.id ? task : undefined;
          const removing = task?.kind === 'remove' && task.id === c.id && this.confirming;
          let body: TemplateResult;
          if (renaming) {
            body = html`<form
              data-kc-part="form"
              @submit=${(e: Event) => {
                e.preventDefault();
                onConfirm();
              }}
            >
              ${field(
                { value: () => renaming.label, setValue: () => {}, id: (n) => this.id_(`${c.id}-${n}`) },
                {
                  label: strings.credentialLabel,
                  name: 'label',
                  value: renaming.label,
                  onInput: (label) => this.set({ task: { ...renaming, label } }),
                  autofocus: true,
                  disabled: this.busy,
                }
              )}
              <button data-kc-part="submit" type="submit" ?disabled=${this.busy || renaming.label.trim() === ''}>${strings.save}</button>
              ${cancel}
            </form>`;
          } else {
            body = html`<span data-kc-part="item-title">${name}</span>
              ${c.createdDate !== undefined ? html`<span data-kc-part="item-detail">${strings.addedOn(this.dateFormatter(c.createdDate))}</span>` : nothing}
              ${removing
                ? html`<span data-kc-part="confirm" role="group">
                    <span data-kc-part="description">${strings.removeConfirm(name)}</span>
                    <button data-kc-part="danger" type="button" ?disabled=${this.busy} @click=${onConfirm}>${strings.remove}</button>
                    ${cancel}
                  </span>`
                : html`<span data-kc-part="actions">
                    ${single && type.updateAction
                      ? html`<button data-kc-part="secondary" type="button" @click=${() => action(type.updateAction!)}>${strings.change}</button>`
                      : nothing}
                    ${!single
                      ? html`<button
                          data-kc-part="secondary"
                          type="button"
                          @click=${() => this.set({ task: { kind: 'rename', id: c.id, label: c.userLabel ?? '' } })}
                        >
                          ${strings.rename}
                        </button>`
                      : nothing}
                    ${type.removeable
                      ? html`<button
                          data-kc-part="secondary"
                          type="button"
                          @click=${() => this.set({ task: { kind: 'remove', id: c.id, name }, confirming: true })}
                        >
                          ${strings.remove}
                        </button>`
                      : nothing}
                  </span>`}`;
          }
          return html`<li data-kc-part="item" data-kc-credential=${c.id}>${body}</li>`;
        })}
      </ul>
      ${type.createAction && !(single && type.credentials.length > 0)
        ? html`<button data-kc-part="secondary" data-kc-action=${type.createAction} type="button" @click=${() => action(type.createAction!)}>
            ${strings.add}
          </button>`
        : nothing}
    </div>`;
  }

  protected override updated(): void {
    // Focus the rename field when it appears.
    const input = this.querySelector<HTMLInputElement>('[data-kc-part="item"] input[autofocus]');
    if (input !== null && document.activeElement !== input && !input.dataset.kcFocused) {
      input.dataset.kcFocused = '';
      input.focus();
    }
  }
}

// ---------------------------------------------------------------------------------------------
// <kc-sessions>

/**
 * `<kc-sessions>`: where the user is signed in (devices and their sessions), with sign-out per
 * session and "everywhere else". Fires `kc-changed` after a sign-out.
 */
export class KcSessions extends KcAccountElement<Device[]> {
  private busy: string | undefined;
  private taskError: unknown;

  protected override load(kc: KeycloakWeb): Promise<Device[]> {
    return kc.account().devices();
  }

  private async signOut(key: string, action: () => Promise<void>): Promise<void> {
    this.busy = key;
    this.taskError = undefined;
    this.requestUpdate();
    try {
      await action();
      this.reload();
      this.emit('kc-changed', undefined);
    } catch (error) {
      this.taskError = error;
    } finally {
      this.busy = undefined;
      this.requestUpdate();
    }
  }

  protected override render(): TemplateResult | typeof nothing {
    const kc = this.instance;
    if (!this.isAuthenticated || kc === undefined) return nothing;
    const strings = this.text;
    const sessions = sessionEntries(this.data ?? []);
    const others = sessions.some((s) => !s.session.current);
    return this.frame(
      'sessions',
      this.heading ?? strings.sessionsTitle,
      html`${this.taskError !== undefined ? errorLine(describeError(strings, this.taskError)) : nothing}
        <ul data-kc-part="list">
          ${sessions.map((entry) => {
            const { session } = entry;
            return html`<li data-kc-part="item" data-kc-session=${session.id} data-kc-current=${ifDefined(session.current ? '' : undefined)}>
              <span data-kc-part="item-title">${deviceName(entry)}</span>
              ${session.current ? html`<span data-kc-part="badge">${strings.thisDevice}</span>` : nothing}
              ${session.ipAddress ? html`<span data-kc-part="item-detail">${session.ipAddress}</span>` : nothing}
              ${session.lastAccess !== undefined
                ? html`<span data-kc-part="item-detail">${strings.lastActive(this.dateFormatter(session.lastAccess))}</span>`
                : nothing}
              ${session.clients.length > 0
                ? html`<span data-kc-part="item-detail">${session.clients.map((c) => c.clientName || c.clientId).join(', ')}</span>`
                : nothing}
              ${!session.current
                ? html`<button
                    data-kc-part="secondary"
                    type="button"
                    ?disabled=${this.busy !== undefined}
                    @click=${() => void this.signOut(session.id, () => kc.account().signOutSession(session.id))}
                  >
                    ${strings.signOutSession}
                  </button>`
                : nothing}
            </li>`;
          })}
        </ul>
        ${others
          ? html`<button
              data-kc-part="danger"
              type="button"
              ?disabled=${this.busy !== undefined}
              @click=${() => void this.signOut('*', () => kc.account().signOutOtherSessions())}
            >
              ${strings.signOutOtherSessions}
            </button>`
          : nothing}`
    );
  }
}

// ---------------------------------------------------------------------------------------------
// <kc-organization-switcher>

/**
 * `<kc-organization-switcher>`: the user's organizations (Phase Two's keycloak-orgs extension) with
 * the active one; switching refreshes the tokens so the `active_organization` claim follows. Renders
 * nothing for a user without organizations, or when the extension is not installed. Fires
 * `kc-switched` (`detail`: the organization).
 */
export class KcOrganizationSwitcher extends KcAccountElement<{ mine: Organization[]; activeId: string | undefined }> {
  private switching = false;
  private taskError: unknown;

  protected override load(kc: KeycloakWeb): Promise<{ mine: Organization[]; activeId: string | undefined }> {
    const orgs = kc.organizations();
    return Promise.all([orgs.mine(), orgs.activeId()]).then(([mine, activeId]) => ({ mine, activeId }));
  }

  private async switchTo(id: string): Promise<void> {
    const kc = this.instance;
    const org = this.data?.mine.find((o) => o.id === id);
    if (kc === undefined || org === undefined) return;
    this.switching = true;
    this.taskError = undefined;
    this.requestUpdate();
    try {
      await kc.organizations().switchTo(id);
      this.reload();
      this.emit('kc-switched', org);
    } catch (error) {
      this.taskError = error;
    } finally {
      this.switching = false;
      this.requestUpdate();
    }
  }

  protected override render(): TemplateResult | typeof nothing {
    if (!this.isAuthenticated) return nothing;
    if (organizationsUnavailable(this.error)) return nothing;
    const data = this.data;
    if (data !== undefined && data.mine.length === 0) return nothing;
    const strings = this.text;
    const id = this.id_('organization');
    return this.frame(
      'organization-switcher',
      this.heading ?? null,
      html`${data !== undefined
        ? html`<div data-kc-part="field" data-kc-field="organization">
            <label data-kc-part="label" for=${id}>${strings.activeOrganization}</label>
            <select
              data-kc-part="input"
              id=${id}
              ?disabled=${this.switching}
              @change=${(e: Event) => void this.switchTo((e.target as HTMLSelectElement).value)}
            >
              ${data.activeId === undefined ? html`<option value="" disabled selected>${strings.noOrganization}</option>` : nothing}
              ${data.mine.map((o) => html`<option value=${o.id} ?selected=${o.id === data.activeId}>${o.displayName || o.name}</option>`)}
            </select>
          </div>`
        : nothing}
      ${this.taskError !== undefined ? errorLine(describeError(strings, this.taskError)) : nothing}`
    );
  }
}
