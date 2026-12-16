/** @jsxImportSource vue */
import {
  computed,
  defineComponent,
  onScopeDispose,
  ref,
  shallowRef,
  watch,
  type PropType,
  type Ref,
  type ShallowRef,
  type SlotsType,
  type VNode,
  type VNodeChild,
} from 'vue';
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
  type LoginResult,
  type LoginStrings,
  type Organization,
  type ProfileAttributeMetadata,
} from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { renderField, useFieldId } from './challenges';
import { RequiredAction, StepUp } from './SignIn';

/*
 * Account widgets (spec/22 phase 4): the signed-in user's profile, credentials, devices and
 * organization, on Keycloak's account REST API (and keycloak-orgs for organizations). Unstyled like
 * the sign-in components: every element carries `data-kc-part`, each widget's root
 * `data-kc-widget`. They render nothing while nobody is signed in.
 */

/** The props every account widget takes. */
export interface AccountWidgetProps {
  /** Replaces some default strings for this widget only. */
  strings?: Partial<LoginStrings>;
  /** Heading of the widget; `null` hides it. Or use the `#title` slot. */
  title?: string | null;
  /** Formats dates (epoch milliseconds). Default: the browser's locale, date and time. */
  formatDate?: (epochMillis: number) => string;
}

const widgetProps = {
  strings: Object as PropType<Partial<LoginStrings>>,
  title: { type: String as PropType<string | null>, default: undefined },
  formatDate: Function as PropType<(epochMillis: number) => string>,
};

type WidgetSlots = SlotsType<{ title?: () => VNode[] }>;

function useWidgetStrings(props: { strings?: Partial<LoginStrings> | undefined }): Readonly<Ref<LoginStrings>> {
  const { strings } = useKeycloak();
  return computed(() => ({ ...strings, ...props.strings }));
}

interface AccountResource<T> {
  data: Readonly<ShallowRef<T | undefined>>;
  error: Readonly<ShallowRef<unknown>>;
  loading: Readonly<Ref<boolean>>;
  reload: () => void;
}

/** Loads `load()` while signed in, again on `reload()`; a newer load wins over an older one. */
function useAccountResource<T>(load: () => Promise<T>): AccountResource<T> {
  const { isAuthenticated } = useKeycloak();
  const data = shallowRef<T | undefined>();
  const error = shallowRef<unknown>(undefined);
  const loading = ref(true);
  const generation = ref(0);
  let latest = 0;
  watch(
    [isAuthenticated, generation],
    ([signedIn]) => {
      if (!signedIn) return;
      const mine = ++latest;
      loading.value = true;
      load().then(
        (value) => {
          if (mine !== latest) return;
          data.value = value;
          error.value = undefined;
          loading.value = false;
        },
        (e: unknown) => {
          if (mine !== latest) return;
          data.value = undefined;
          error.value = e;
          loading.value = false;
        }
      );
    },
    { immediate: true }
  );
  onScopeDispose(() => {
    latest += 1;
  });
  return { data, error, loading, reload: () => (generation.value += 1) };
}

function renderFrame(o: {
  widget: string;
  title: string | null;
  titleSlot: (() => VNode[]) | undefined;
  strings: LoginStrings;
  loading: boolean;
  error: unknown;
  reload: () => void;
  children: VNodeChild[];
}): VNode {
  return (
    <section data-kc-root="" data-kc-widget={o.widget} aria-busy={o.loading}>
      {o.titleSlot || o.title !== null ? (
        <div data-kc-part="header">
          <h2 data-kc-part="title">{o.titleSlot ? o.titleSlot() : o.title}</h2>
        </div>
      ) : null}
      {o.error !== undefined ? (
        <div data-kc-part="message" role="alert">
          <p>{describeError(o.strings, o.error)}</p>
          <button data-kc-part="secondary" type="button" onClick={o.reload}>
            {o.strings.retry}
          </button>
        </div>
      ) : null}
      {o.loading && o.error === undefined ? <p data-kc-part="status">{o.strings.loading}</p> : null}
      {o.children}
    </section>
  );
}

function titleOr(title: string | null | undefined, fallback: string | null): string | null {
  return title === undefined ? fallback : title;
}

function renderError(strings: LoginStrings, error: unknown): VNode | null {
  return error !== undefined ? (
    <p data-kc-part="error" role="alert">
      {describeError(strings, error)}
    </p>
  ) : null;
}

// ---------------------------------------------------------------------------------------------
// <Profile>

/**
 * The user's profile as the realm's declarative user profile defines it: labels, required and
 * read-only attributes, select options. Keycloak validates on save; its errors appear under their
 * fields. Emits `saved` with the profile as read back.
 */
export const Profile = defineComponent({
  name: 'Profile',
  props: widgetProps,
  emits: { saved: (_profile: AccountProfile) => true },
  slots: Object as WidgetSlots,
  setup(props, { emit, slots }) {
    const { kc, isAuthenticated } = useKeycloak();
    const strings = useWidgetStrings(props);
    const id = useFieldId();
    const resource = useAccountResource(() => kc.account().profile());
    // The profile as last saved (read back after a save), else as loaded.
    const saved = shallowRef<AccountProfile | undefined>();
    // What the user changed since, on top of it.
    const edits = shallowRef<Record<string, string[]>>({});
    const errors = shallowRef<Record<string, KeycloakMessage[]>>({});
    const status = ref<'idle' | 'saving' | 'saved'>('idle');
    const saveError = shallowRef<unknown>(undefined);
    const profile = computed(() => saved.value ?? resource.data.value);
    const values = computed(() => ({ ...(profile.value === undefined ? {} : profileValues(profile.value)), ...edits.value }));

    const save = async (e: Event) => {
      e.preventDefault();
      const current = profile.value;
      if (current === undefined) return;
      status.value = 'saving';
      errors.value = {};
      saveError.value = undefined;
      try {
        await kc.account().updateProfile(profileUpdate(current, values.value));
        const reread = await kc.account().profile();
        saved.value = reread;
        edits.value = {};
        status.value = 'saved';
        emit('saved', reread);
      } catch (error) {
        status.value = 'idle';
        if (error instanceof ProfileError) errors.value = error.fieldErrors;
        else saveError.value = error;
      }
    };

    return () => {
      if (!isAuthenticated.value) return null;
      const s = strings.value;
      const current = profile.value;
      const message = (m: KeycloakMessage[] | undefined) => fieldMessage(s, m);
      const formError = message(errors.value['']);
      return renderFrame({
        widget: 'profile',
        title: titleOr(props.title, s.profileTitle),
        titleSlot: slots.title,
        strings: s,
        loading: resource.loading.value,
        error: resource.error.value,
        reload: resource.reload,
        children: [
          current !== undefined ? (
            <form data-kc-part="form" onSubmit={(e: Event) => void save(e)} novalidate>
              {current.metadata.map((m) =>
                renderProfileField({
                  id,
                  metadata: m,
                  label: keycloakMessage(s, m.displayName),
                  values: values.value[m.name] ?? [],
                  onChange: (v) => {
                    status.value = 'idle';
                    edits.value = { ...edits.value, [m.name]: v };
                  },
                  error: message(errors.value[m.name]),
                  disabled: status.value === 'saving',
                })
              )}
              {formError ? (
                <p data-kc-part="error" role="alert">
                  {formError}
                </p>
              ) : null}
              {renderError(s, saveError.value)}
              {Object.keys(errors.value).length > 0 && !formError ? (
                <p data-kc-part="message" role="alert">
                  {errorMessage(s, 'invalid_profile')}
                </p>
              ) : null}
              <button data-kc-part="submit" type="submit" disabled={status.value === 'saving'}>
                {s.save}
              </button>
              {status.value === 'saved' ? (
                <p data-kc-part="status" role="status">
                  {s.saved}
                </p>
              ) : null}
            </form>
          ) : null,
        ],
      });
    };
  },
});

function renderProfileField(o: {
  id: string;
  metadata: ProfileAttributeMetadata;
  label: string;
  values: string[];
  onChange: (values: string[]) => void;
  error: string | undefined;
  disabled: boolean;
}): VNode {
  const m = o.metadata;
  const id = `${o.id}-${m.name}`;
  const disabled = o.disabled || m.readOnly;
  const single = o.values[0] ?? '';
  const kind = profileFieldKind(m);
  if (kind === 'input') {
    return renderField({
      id: o.id,
      label: o.label,
      name: m.name,
      type: attributeInputType(m.inputType, m.name),
      value: single,
      onInput: (v) => o.onChange(v === '' ? [] : [v]),
      autocomplete: attributeAutocomplete(m.name),
      disabled,
      error: o.error,
    });
  }
  const common = {
    'data-kc-part': 'input',
    id,
    name: m.name,
    disabled,
    required: m.required,
    'aria-invalid': o.error ? true : undefined,
    'aria-describedby': o.error ? `${id}-error` : undefined,
  } as const;
  const singleValue = (e: Event) => {
    const value = (e.target as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement).value;
    o.onChange(value === '' ? [] : [value]);
  };
  return (
    <div data-kc-part="field" data-kc-field={m.name} data-invalid={o.error ? '' : undefined}>
      <label data-kc-part="label" for={id}>
        {o.label}
      </label>
      {kind === 'textarea' ? (
        <textarea {...common} value={single} onInput={singleValue} />
      ) : kind === 'multiselect' ? (
        <select
          {...common}
          multiple
          onChange={(e: Event) => o.onChange([...(e.target as HTMLSelectElement).selectedOptions].map((option) => option.value))}
        >
          {m.options.map((option) => (
            <option key={option} value={option} selected={o.values.includes(option)}>
              {option}
            </option>
          ))}
        </select>
      ) : (
        <select {...common} value={single} onChange={singleValue}>
          {!m.required ? <option value="" /> : null}
          {m.options.map((option) => (
            <option key={option} value={option}>
              {option}
            </option>
          ))}
        </select>
      )}
      {o.error ? (
        <p data-kc-part="error" id={`${id}-error`} role="alert">
          {o.error}
        </p>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// <Credentials>

type CredentialTask =
  | { kind: 'remove'; id: string; name: string }
  | { kind: 'rename'; id: string; label: string }
  | { kind: 'action'; alias: string; title: string }
  | { kind: 'passkey' };

/**
 * How the user signs in: password, authenticator apps, passkeys, recovery codes… with add, change,
 * rename and remove. A passkey is added with the browser's passkey dialog (`kc.registerNewPasskey`);
 * other types run their required action in place (`<RequiredAction>`). Removing asks to confirm and,
 * when the sign-in is older than `maxAuthAge`, asks the user to confirm it's them first; so does
 * adding a passkey when Keycloak asks for a recent sign-in. Emits `changed` after any change.
 */
export const Credentials = defineComponent({
  name: 'Credentials',
  props: {
    ...widgetProps,
    /**
     * Seconds since sign-in after which removing a credential first asks the user to confirm it's
     * them (a step-up with `max_age=0`). Default 300, Keycloak's default for app-initiated actions.
     * Adding and changing credentials run Keycloak's required actions, which apply the realm's own rule.
     */
    maxAuthAge: Number,
    /** Credential types to leave out (`['password']`, …). */
    hiddenTypes: Array as PropType<string[]>,
    /** The label of a passkey added here. Default: none (Keycloak names it after the authenticator). */
    passkeyLabel: String,
  },
  emits: { changed: () => true },
  slots: Object as WidgetSlots,
  setup(props, { emit, slots }) {
    const { kc, isAuthenticated } = useKeycloak();
    const strings = useWidgetStrings(props);
    const id = useFieldId();
    const resource = useAccountResource(() => kc.account().credentials());
    const task = shallowRef<CredentialTask | undefined>();
    const confirming = ref(false);
    const stepUp = ref(false);
    const busy = ref(false);
    const taskError = shallowRef<unknown>(undefined);

    const finish = (changed: boolean) => {
      task.value = undefined;
      confirming.value = false;
      stepUp.value = false;
      if (changed) {
        resource.reload();
        emit('changed');
      }
    };

    const run = async (t: CredentialTask) => {
      busy.value = true;
      taskError.value = undefined;
      try {
        if (t.kind === 'remove') await kc.account().removeCredential(t.id);
        if (t.kind === 'rename') await kc.account().renameCredential(t.id, t.label);
        if (t.kind === 'passkey') await kc.registerNewPasskey(props.passkeyLabel);
        finish(true);
      } catch (error) {
        if (t.kind === 'passkey' && error instanceof NativeAuthError && error.code === 'insufficient_authorization') {
          // The sign-in is older than the realm allows for adding a passkey: confirm it's you, then retry.
          task.value = t;
          stepUp.value = true;
        } else if (!(error instanceof NativeAuthError && error.code === 'passkey_cancelled')) {
          taskError.value = error;
        }
      } finally {
        busy.value = false;
      }
    };

    const confirmRemove = (t: Extract<CredentialTask, { kind: 'remove' }>) => {
      const age = kc.authenticationAge();
      if (age === undefined || age > (props.maxAuthAge ?? 300)) stepUp.value = true;
      else void run(t);
    };

    return () => {
      if (!isAuthenticated.value) return null;
      const s = strings.value;
      const current = task.value;
      if (current?.kind === 'action') {
        return (
          <section data-kc-root="" data-kc-widget="credentials">
            <RequiredAction
              alias={current.alias}
              strings={props.strings}
              title={current.title}
              onResult={(r: LoginResult) => finish(r.kind === 'authorized' && r.kcActionStatus === 'success')}
            />
          </section>
        );
      }
      if (stepUp.value && (current?.kind === 'remove' || current?.kind === 'passkey')) {
        return (
          <section data-kc-root="" data-kc-widget="credentials">
            <StepUp
              maxAge={0}
              title={s.confirmItsYou}
              strings={props.strings}
              onResult={(r: LoginResult) => {
                stepUp.value = false;
                if (r.kind === 'authorized') void run(current);
                else finish(false);
              }}
            />
          </section>
        );
      }

      const types = visibleCredentialTypes(resource.data.value ?? [], props.hiddenTypes);
      return renderFrame({
        widget: 'credentials',
        title: titleOr(props.title, s.credentialsTitle),
        titleSlot: slots.title,
        strings: s,
        loading: resource.loading.value,
        error: resource.error.value,
        reload: resource.reload,
        children: [
          renderError(s, taskError.value),
          ...types.map((type) =>
            renderCredentialType({
              id,
              type,
              strings: s,
              formatDate: props.formatDate ?? formatDateTime,
              task: current,
              confirming: confirming.value,
              busy: busy.value,
              onAction: (alias) => {
                if (PASSKEY_CREDENTIAL_TYPES.has(type.type)) void run({ kind: 'passkey' });
                else task.value = { kind: 'action', alias, title: keycloakMessage(s, type.displayName) };
              },
              onRename: (credentialId, label) => (task.value = { kind: 'rename', id: credentialId, label }),
              onRemove: (credentialId, name) => {
                task.value = { kind: 'remove', id: credentialId, name };
                confirming.value = true;
              },
              onLabelChange: (label) => {
                if (task.value?.kind === 'rename') task.value = { ...task.value, label };
              },
              onConfirm: () => {
                const t = task.value;
                if (t?.kind === 'remove') confirmRemove(t);
                else if (t?.kind === 'rename') void run(t);
              },
              onCancel: () => finish(false),
            })
          ),
        ],
      });
    };
  },
});

function renderCredentialType(o: {
  id: string;
  type: CredentialType;
  strings: LoginStrings;
  formatDate: (ms: number) => string;
  task: CredentialTask | undefined;
  confirming: boolean;
  busy: boolean;
  onAction: (alias: string) => void;
  onRename: (id: string, label: string) => void;
  onRemove: (id: string, name: string) => void;
  onLabelChange: (label: string) => void;
  onConfirm: () => void;
  onCancel: () => void;
}): VNode {
  const { type, strings, task } = o;
  const typeName = keycloakMessage(strings, type.displayName);
  const single = isSingleCredentialType(type);
  return (
    <div key={type.type} data-kc-part="credential-type" data-kc-credential-type={type.type}>
      <h3 data-kc-part="subtitle">{typeName}</h3>
      {type.helpText ? <p data-kc-part="description">{keycloakMessage(strings, type.helpText)}</p> : null}
      <ul data-kc-part="list">
        {type.credentials.map((c) => {
          const name = c.userLabel || typeName;
          const renaming = task?.kind === 'rename' && task.id === c.id ? task : undefined;
          const removing = task?.kind === 'remove' && task.id === c.id && o.confirming;
          return (
            <li key={c.id} data-kc-part="item" data-kc-credential={c.id}>
              {renaming ? (
                <form
                  data-kc-part="form"
                  onSubmit={(e: Event) => {
                    e.preventDefault();
                    o.onConfirm();
                  }}
                >
                  {renderField({
                    id: `${o.id}-${c.id}`,
                    label: strings.credentialLabel,
                    name: 'label',
                    value: renaming.label,
                    onInput: o.onLabelChange,
                    autofocus: true,
                    disabled: o.busy,
                  })}
                  <button data-kc-part="submit" type="submit" disabled={o.busy || renaming.label.trim() === ''}>
                    {strings.save}
                  </button>
                  <button data-kc-part="cancel" type="button" onClick={o.onCancel}>
                    {strings.cancel}
                  </button>
                </form>
              ) : (
                [
                  <span data-kc-part="item-title">{name}</span>,
                  c.createdDate !== undefined ? <span data-kc-part="item-detail">{strings.addedOn(o.formatDate(c.createdDate))}</span> : null,
                  removing ? (
                    <span data-kc-part="confirm" role="group">
                      <span data-kc-part="description">{strings.removeConfirm(name)}</span>
                      <button data-kc-part="danger" type="button" disabled={o.busy} onClick={o.onConfirm}>
                        {strings.remove}
                      </button>
                      <button data-kc-part="cancel" type="button" onClick={o.onCancel}>
                        {strings.cancel}
                      </button>
                    </span>
                  ) : (
                    <span data-kc-part="actions">
                      {single && type.updateAction ? (
                        <button data-kc-part="secondary" type="button" onClick={() => o.onAction(type.updateAction!)}>
                          {strings.change}
                        </button>
                      ) : null}
                      {!single ? (
                        <button data-kc-part="secondary" type="button" onClick={() => o.onRename(c.id, c.userLabel ?? '')}>
                          {strings.rename}
                        </button>
                      ) : null}
                      {type.removeable ? (
                        <button data-kc-part="secondary" type="button" onClick={() => o.onRemove(c.id, name)}>
                          {strings.remove}
                        </button>
                      ) : null}
                    </span>
                  ),
                ]
              )}
            </li>
          );
        })}
      </ul>
      {type.createAction && !(single && type.credentials.length > 0) ? (
        <button data-kc-part="secondary" data-kc-action={type.createAction} type="button" onClick={() => o.onAction(type.createAction!)}>
          {strings.add}
        </button>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// <Sessions>

/** Where the user is signed in (devices and their sessions), with sign-out per session and "everywhere else". Emits `changed` after a sign-out. */
export const Sessions = defineComponent({
  name: 'Sessions',
  props: widgetProps,
  emits: { changed: () => true },
  slots: Object as WidgetSlots,
  setup(props, { emit, slots }) {
    const { kc, isAuthenticated } = useKeycloak();
    const strings = useWidgetStrings(props);
    const resource = useAccountResource(() => kc.account().devices());
    const busy = ref<string | undefined>();
    const taskError = shallowRef<unknown>(undefined);

    const signOut = async (key: string, action: () => Promise<void>) => {
      busy.value = key;
      taskError.value = undefined;
      try {
        await action();
        resource.reload();
        emit('changed');
      } catch (error) {
        taskError.value = error;
      } finally {
        busy.value = undefined;
      }
    };

    return () => {
      if (!isAuthenticated.value) return null;
      const s = strings.value;
      const formatDate = props.formatDate ?? formatDateTime;
      const sessions = sessionEntries(resource.data.value ?? []);
      const others = sessions.some((entry) => !entry.session.current);
      return renderFrame({
        widget: 'sessions',
        title: titleOr(props.title, s.sessionsTitle),
        titleSlot: slots.title,
        strings: s,
        loading: resource.loading.value,
        error: resource.error.value,
        reload: resource.reload,
        children: [
          renderError(s, taskError.value),
          <ul data-kc-part="list">
            {sessions.map((entry) => {
              const { session } = entry;
              return (
                <li key={session.id} data-kc-part="item" data-kc-session={session.id} data-kc-current={session.current ? '' : undefined}>
                  <span data-kc-part="item-title">{deviceName(entry)}</span>
                  {session.current ? <span data-kc-part="badge">{s.thisDevice}</span> : null}
                  {session.ipAddress ? <span data-kc-part="item-detail">{session.ipAddress}</span> : null}
                  {session.lastAccess !== undefined ? <span data-kc-part="item-detail">{s.lastActive(formatDate(session.lastAccess))}</span> : null}
                  {session.clients.length > 0 ? (
                    <span data-kc-part="item-detail">{session.clients.map((c) => c.clientName || c.clientId).join(', ')}</span>
                  ) : null}
                  {!session.current ? (
                    <button
                      data-kc-part="secondary"
                      type="button"
                      disabled={busy.value !== undefined}
                      onClick={() => void signOut(session.id, () => kc.account().signOutSession(session.id))}
                    >
                      {s.signOutSession}
                    </button>
                  ) : null}
                </li>
              );
            })}
          </ul>,
          others ? (
            <button
              data-kc-part="danger"
              type="button"
              disabled={busy.value !== undefined}
              onClick={() => void signOut('*', () => kc.account().signOutOtherSessions())}
            >
              {s.signOutOtherSessions}
            </button>
          ) : null,
        ],
      });
    };
  },
});

// ---------------------------------------------------------------------------------------------
// <OrganizationSwitcher>

/**
 * The user's organizations (Phase Two's keycloak-orgs extension) with the active one; switching
 * refreshes the tokens so the `active_organization` claim follows, then emits `switched` with the
 * organization. Renders nothing for a user without organizations, or when the extension is not
 * installed (or not reachable). No heading unless `title` (or `#title`) is given.
 */
export const OrganizationSwitcher = defineComponent({
  name: 'OrganizationSwitcher',
  props: widgetProps,
  emits: { switched: (_organization: Organization) => true },
  slots: Object as WidgetSlots,
  setup(props, { emit, slots }) {
    const { kc, isAuthenticated } = useKeycloak();
    const strings = useWidgetStrings(props);
    const id = `${useFieldId()}-organization`;
    const resource = useAccountResource(async () => {
      const orgs = kc.organizations();
      const [mine, activeId] = await Promise.all([orgs.mine(), orgs.activeId()]);
      return { mine, activeId };
    });
    const switching = ref(false);
    const taskError = shallowRef<unknown>(undefined);

    const switchTo = async (orgId: string) => {
      const org = resource.data.value?.mine.find((o) => o.id === orgId);
      if (org === undefined) return;
      switching.value = true;
      taskError.value = undefined;
      try {
        await kc.organizations().switchTo(orgId);
        resource.reload();
        emit('switched', org);
      } catch (error) {
        taskError.value = error;
      } finally {
        switching.value = false;
      }
    };

    return () => {
      if (!isAuthenticated.value) return null;
      // Not installed or no organizations: nothing to switch. Without keycloak-orgs the endpoint is a
      // 404, which a cross-origin page usually sees as a failed preflight (a network error).
      if (organizationsUnavailable(resource.error.value)) return null;
      const data = resource.data.value;
      if (data !== undefined && data.mine.length === 0) return null;
      const s = strings.value;
      return renderFrame({
        widget: 'organization-switcher',
        title: titleOr(props.title, null),
        titleSlot: slots.title,
        strings: s,
        loading: resource.loading.value,
        error: resource.error.value,
        reload: resource.reload,
        children: [
          data !== undefined ? (
            <div data-kc-part="field" data-kc-field="organization">
              <label data-kc-part="label" for={id}>
                {s.activeOrganization}
              </label>
              <select
                data-kc-part="input"
                id={id}
                value={data.activeId ?? ''}
                disabled={switching.value}
                onChange={(e: Event) => void switchTo((e.target as HTMLSelectElement).value)}
              >
                {data.activeId === undefined ? (
                  <option value="" disabled>
                    {s.noOrganization}
                  </option>
                ) : null}
                {data.mine.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.displayName || o.name}
                  </option>
                ))}
              </select>
            </div>
          ) : null,
          renderError(s, taskError.value),
        ],
      });
    };
  },
});
