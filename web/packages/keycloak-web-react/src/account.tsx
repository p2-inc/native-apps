import { useCallback, useEffect, useId, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import {
  errorMessage,
  keycloakMessage,
  NativeAuthError,
  ProfileError,
  type AccountProfile,
  type CredentialType,
  type Device,
  type KeycloakMessage,
  type LoginStrings,
  type Organization,
  type ProfileAttributeMetadata,
} from '@p2-inc/keycloak-web';
import { Field } from './challenges';
import { useKeycloak, useKeycloakContext } from './context';
import { RequiredAction, StepUp } from './SignIn';

/*
 * Account widgets (spec/22 phase 4): the signed-in user's profile, credentials, devices and
 * organization, on Keycloak's account REST API (and keycloak-orgs for organizations). Unstyled like
 * the sign-in components: every element carries `data-kc-part`, each widget's root
 * `data-kc-widget`. They render nothing while nobody is signed in.
 */

export interface AccountWidgetProps {
  /** Replaces some default strings for this widget only. */
  strings?: Partial<LoginStrings>;
  /** Heading of the widget; `null` hides it. */
  title?: ReactNode;
  /** Formats dates (epoch milliseconds). Default: the browser's locale, date and time. */
  formatDate?: (epochMillis: number) => string;
  className?: string;
}

function useWidgetStrings(override: Partial<LoginStrings> | undefined): LoginStrings {
  const { strings } = useKeycloakContext();
  return useMemo(() => ({ ...strings, ...override }), [strings, override]);
}

const defaultFormatDate = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** Loads `load()` while signed in, with `reload`. */
function useAccountResource<T>(load: () => Promise<T>): {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
} {
  const { isAuthenticated } = useKeycloak();
  const [state, setState] = useState<{ data?: T; error?: unknown; loading: boolean }>({ loading: true });
  const [generation, setGeneration] = useState(0);
  useEffect(() => {
    if (!isAuthenticated) return;
    let active = true;
    setState((s) => ({ ...s, loading: true }));
    load().then(
      (data) => active && setState({ data, loading: false }),
      (error: unknown) => active && setState({ error, loading: false })
    );
    return () => {
      active = false;
    };
    // `load` is recreated each render; reload on sign-in and on demand only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAuthenticated, generation]);
  const reload = useCallback(() => setGeneration((g) => g + 1), []);
  return { data: state.data, error: state.error, loading: state.loading, reload };
}

function describeError(strings: LoginStrings, error: unknown): string {
  if (error instanceof NativeAuthError) return errorMessage(strings, error.code) ?? error.code;
  return errorMessage(strings, 'network_error') ?? String(error);
}

function WidgetFrame(props: {
  widget: string;
  title: ReactNode;
  className?: string;
  strings: LoginStrings;
  loading: boolean;
  error: unknown;
  reload: () => void;
  children: ReactNode;
}) {
  return (
    <section data-kc-root="" data-kc-widget={props.widget} className={props.className} aria-busy={props.loading}>
      {props.title !== null && (
        <div data-kc-part="header">
          <h2 data-kc-part="title">{props.title}</h2>
        </div>
      )}
      {props.error !== undefined && (
        <div data-kc-part="message" role="alert">
          <p>{describeError(props.strings, props.error)}</p>
          <button data-kc-part="secondary" type="button" onClick={props.reload}>
            {props.strings.retry}
          </button>
        </div>
      )}
      {props.loading && props.error === undefined && <p data-kc-part="status">{props.strings.loading}</p>}
      {props.children}
    </section>
  );
}

// ---------------------------------------------------------------------------------------------
// <Profile>

const AUTOCOMPLETE: Record<string, string> = {
  username: 'username',
  email: 'email',
  firstName: 'given-name',
  lastName: 'family-name',
};

const ROOT_ATTRIBUTES = ['username', 'email', 'firstName', 'lastName'] as const;

function profileValues(profile: AccountProfile): Record<string, string[]> {
  const values: Record<string, string[]> = { ...profile.attributes };
  for (const name of ROOT_ATTRIBUTES) {
    const v = profile[name];
    values[name] = v === undefined ? [] : [v];
  }
  return values;
}

export interface ProfileProps extends AccountWidgetProps {
  /** Called after Keycloak accepted the changes. */
  onSaved?: (profile: AccountProfile) => void;
}

/**
 * The user's profile as the realm's declarative user profile defines it: labels, required and
 * read-only attributes, select options. Keycloak validates on save; its errors appear under their
 * fields.
 */
export function Profile(props: ProfileProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useWidgetStrings(props.strings);
  const resource = useAccountResource(() => kc.account().profile());
  // The profile as last saved (read back after a save), else as loaded.
  const [saved, setSaved] = useState<AccountProfile | undefined>();
  // What the user changed since, on top of it.
  const [edits, setEdits] = useState<Record<string, string[]>>({});
  const [errors, setErrors] = useState<Record<string, KeycloakMessage[]>>({});
  const [status, setStatus] = useState<'idle' | 'saving' | 'saved'>('idle');
  const [saveError, setSaveError] = useState<unknown>(undefined);
  const profile = saved ?? resource.data;
  const values = useMemo(() => ({ ...(profile === undefined ? {} : profileValues(profile)), ...edits }), [profile, edits]);

  if (!isAuthenticated) return null;

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (profile === undefined) return;
    setStatus('saving');
    setErrors({});
    setSaveError(undefined);
    const editable = profile.metadata.filter((m) => !m.readOnly).map((m) => m.name);
    const attributes: Record<string, string[]> = {};
    for (const name of editable) {
      if (!(ROOT_ATTRIBUTES as readonly string[]).includes(name)) attributes[name] = values[name] ?? [];
    }
    const first = (name: string) => values[name]?.[0];
    try {
      await kc.account().updateProfile({
        ...(profile.username !== undefined && { username: first('username') ?? profile.username }),
        ...(first('email') !== undefined && { email: first('email') }),
        ...(first('firstName') !== undefined && { firstName: first('firstName') }),
        ...(first('lastName') !== undefined && { lastName: first('lastName') }),
        ...(Object.keys(attributes).length > 0 && { attributes }),
      });
      const reread = await kc.account().profile();
      setSaved(reread);
      setEdits({});
      setStatus('saved');
      props.onSaved?.(reread);
    } catch (error) {
      setStatus('idle');
      if (error instanceof ProfileError) setErrors(error.fieldErrors);
      else setSaveError(error);
    }
  };

  const message = (m: KeycloakMessage[] | undefined) =>
    m === undefined || m.length === 0 ? undefined : m.map((x) => keycloakMessage(strings, x.key, x.params)).join(' ');
  const formError = message(errors['']);

  return (
    <WidgetFrame widget="profile" title={props.title ?? strings.profileTitle} className={props.className} strings={strings} loading={resource.loading} error={resource.error} reload={resource.reload}>
      {profile !== undefined && (
        <form data-kc-part="form" onSubmit={(e) => void save(e)} noValidate>
          {profile.metadata.map((m) => (
            <ProfileField
              key={m.name}
              metadata={m}
              label={keycloakMessage(strings, m.displayName)}
              values={values[m.name] ?? []}
              onChange={(v) => {
                setStatus('idle');
                setEdits((current) => ({ ...current, [m.name]: v }));
              }}
              error={message(errors[m.name])}
              disabled={status === 'saving'}
            />
          ))}
          {formError && (
            <p data-kc-part="error" role="alert">
              {formError}
            </p>
          )}
          {saveError !== undefined && (
            <p data-kc-part="error" role="alert">
              {describeError(strings, saveError)}
            </p>
          )}
          {Object.keys(errors).length > 0 && !formError && (
            <p data-kc-part="message" role="alert">
              {errorMessage(strings, 'invalid_profile')}
            </p>
          )}
          <button data-kc-part="submit" type="submit" disabled={status === 'saving'}>
            {strings.save}
          </button>
          {status === 'saved' && (
            <p data-kc-part="status" role="status">
              {strings.saved}
            </p>
          )}
        </form>
      )}
    </WidgetFrame>
  );
}

function ProfileField(props: {
  metadata: ProfileAttributeMetadata;
  label: string;
  values: string[];
  onChange: (values: string[]) => void;
  error?: string;
  disabled: boolean;
}) {
  const { metadata: m } = props;
  const id = `kc${useId().replace(/:/g, '')}-${m.name}`;
  const disabled = props.disabled || m.readOnly;
  const single = props.values[0] ?? '';
  const select = m.inputType === 'select' || m.inputType === 'multiselect' || (m.inputType === undefined && m.options.length > 0);
  if (!select && m.inputType !== 'textarea') {
    return (
      <Field
        label={props.label}
        name={m.name}
        type={m.inputType === 'html5-email' || m.name === 'email' ? 'email' : m.inputType?.startsWith('html5-') ? m.inputType.slice(6) : 'text'}
        value={single}
        onChange={(v) => props.onChange(v === '' ? [] : [v])}
        autoComplete={AUTOCOMPLETE[m.name]}
        disabled={disabled}
        error={props.error}
      />
    );
  }
  const common = {
    'data-kc-part': 'input',
    id,
    name: m.name,
    disabled,
    required: m.required,
    'aria-invalid': props.error ? true : undefined,
    'aria-describedby': props.error ? `${id}-error` : undefined,
  } as const;
  return (
    <div data-kc-part="field" data-kc-field={m.name} data-invalid={props.error ? '' : undefined}>
      <label data-kc-part="label" htmlFor={id}>
        {props.label}
      </label>
      {m.inputType === 'textarea' ? (
        <textarea {...common} value={single} onChange={(e) => props.onChange(e.target.value === '' ? [] : [e.target.value])} />
      ) : m.inputType === 'multiselect' || m.multivalued ? (
        <select {...common} multiple value={props.values} onChange={(e) => props.onChange([...e.target.selectedOptions].map((o) => o.value))}>
          {m.options.map((o) => (
            <option key={o} value={o}>
              {o}
            </option>
          ))}
        </select>
      ) : (
        <select {...common} value={single} onChange={(e) => props.onChange(e.target.value === '' ? [] : [e.target.value])}>
          {!m.required && <option value="" />}
          {m.options.map((o) => (
            <option key={o} value={o}>
              {o}
            </option>
          ))}
        </select>
      )}
      {props.error && (
        <p data-kc-part="error" id={`${id}-error`} role="alert">
          {props.error}
        </p>
      )}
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

/** Credential types added with the browser's own passkey dialog instead of a required action. */
const PASSKEY_TYPES = new Set(['webauthn-passwordless']);

export interface CredentialsProps extends AccountWidgetProps {
  /**
   * Seconds since sign-in after which removing a credential first asks the user to confirm it's
   * them (a step-up with `max_age=0`). Default 300, Keycloak's default for app-initiated actions.
   * Adding and changing credentials run Keycloak's required actions, which apply the realm's own rule.
   */
  maxAuthAge?: number;
  /** Credential types to leave out (`['password']`, …). */
  hiddenTypes?: string[];
  /** Called after any change (added, renamed, removed). */
  onChanged?: () => void;
  /** The label of a passkey added here. Default: none (Keycloak names it after the authenticator). */
  passkeyLabel?: string;
}

/**
 * How the user signs in: password, authenticator apps, passkeys, recovery codes… with add, change,
 * rename and remove. A passkey is added with the browser's passkey dialog (`kc.registerNewPasskey`);
 * other types run their required action in place (`<RequiredAction>`). Removing asks to confirm and,
 * when the sign-in is older than `maxAuthAge`, asks the user to confirm it's them first; so does
 * adding a passkey when Keycloak asks for a recent sign-in.
 */
export function Credentials(props: CredentialsProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useWidgetStrings(props.strings);
  const formatDate = props.formatDate ?? defaultFormatDate;
  const resource = useAccountResource(() => kc.account().credentials());
  const [task, setTask] = useState<CredentialTask | undefined>();
  const [confirming, setConfirming] = useState(false);
  const [stepUp, setStepUp] = useState(false);
  const [busy, setBusy] = useState(false);
  const [taskError, setTaskError] = useState<unknown>(undefined);

  if (!isAuthenticated) return null;
  const maxAuthAge = props.maxAuthAge ?? 300;

  const finish = (changed: boolean) => {
    setTask(undefined);
    setConfirming(false);
    setStepUp(false);
    if (changed) {
      resource.reload();
      props.onChanged?.();
    }
  };

  const run = async (t: CredentialTask) => {
    setBusy(true);
    setTaskError(undefined);
    try {
      if (t.kind === 'remove') await kc.account().removeCredential(t.id);
      if (t.kind === 'rename') await kc.account().renameCredential(t.id, t.label);
      if (t.kind === 'passkey') await kc.registerNewPasskey(props.passkeyLabel);
      finish(true);
    } catch (error) {
      if (t.kind === 'passkey' && error instanceof NativeAuthError && error.code === 'insufficient_authorization') {
        // The sign-in is older than the realm allows for adding a passkey: confirm it's you, then retry.
        setTask(t);
        setStepUp(true);
      } else if (!(error instanceof NativeAuthError && error.code === 'passkey_cancelled')) {
        setTaskError(error);
      }
    } finally {
      setBusy(false);
    }
  };

  const confirmRemove = (t: Extract<CredentialTask, { kind: 'remove' }>) => {
    const age = kc.authenticationAge();
    if (age === undefined || age > maxAuthAge) setStepUp(true);
    else void run(t);
  };

  const hidden = new Set(props.hiddenTypes ?? []);
  const types = (resource.data ?? []).filter((t) => !hidden.has(t.type) && (t.credentials.length > 0 || t.createAction !== undefined));

  if (task?.kind === 'action') {
    return (
      <section data-kc-root="" data-kc-widget="credentials" className={props.className}>
        <RequiredAction
          alias={task.alias}
          strings={props.strings}
          title={task.title}
          onResult={(r) => finish(r.kind === 'authorized' && r.kcActionStatus === 'success')}
        />
      </section>
    );
  }
  if (stepUp && (task?.kind === 'remove' || task?.kind === 'passkey')) {
    return (
      <section data-kc-root="" data-kc-widget="credentials" className={props.className}>
        <StepUp
          maxAge={0}
          title={strings.confirmItsYou}
          strings={props.strings}
          onResult={(r) => {
            setStepUp(false);
            if (r.kind === 'authorized') void run(task);
            else finish(false);
          }}
        />
      </section>
    );
  }

  return (
    <WidgetFrame widget="credentials" title={props.title ?? strings.credentialsTitle} className={props.className} strings={strings} loading={resource.loading} error={resource.error} reload={resource.reload}>
      {taskError !== undefined && (
        <p data-kc-part="error" role="alert">
          {describeError(strings, taskError)}
        </p>
      )}
      {types.map((type) => (
        <CredentialTypeView
          key={type.type}
          type={type}
          strings={strings}
          formatDate={formatDate}
          task={task}
          confirming={confirming}
          busy={busy}
          onAction={(alias) =>
            PASSKEY_TYPES.has(type.type) ? void run({ kind: 'passkey' }) : setTask({ kind: 'action', alias, title: keycloakMessage(strings, type.displayName) })
          }
          onRename={(id, label) => setTask({ kind: 'rename', id, label })}
          onRemove={(id, name) => {
            setTask({ kind: 'remove', id, name });
            setConfirming(true);
          }}
          onLabelChange={(label) => task?.kind === 'rename' && setTask({ ...task, label })}
          onConfirm={() => {
            if (task?.kind === 'remove') confirmRemove(task);
            else if (task?.kind === 'rename') void run(task);
          }}
          onCancel={() => finish(false)}
        />
      ))}
    </WidgetFrame>
  );
}

function CredentialTypeView(props: {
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
}) {
  const { type, strings, task } = props;
  const typeName = keycloakMessage(strings, type.displayName);
  // Password-like types (one credential, changed through an action) offer "Change", the others "Add".
  const single = type.updateAction !== undefined && !type.removeable;
  return (
    <div data-kc-part="credential-type" data-kc-credential-type={type.type}>
      <h3 data-kc-part="subtitle">{typeName}</h3>
      {type.helpText && <p data-kc-part="description">{keycloakMessage(strings, type.helpText)}</p>}
      <ul data-kc-part="list">
        {type.credentials.map((c) => {
          const name = c.userLabel || typeName;
          const renaming = task?.kind === 'rename' && task.id === c.id;
          const removing = task?.kind === 'remove' && task.id === c.id && props.confirming;
          return (
            <li key={c.id} data-kc-part="item" data-kc-credential={c.id}>
              {renaming ? (
                <form
                  data-kc-part="form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    props.onConfirm();
                  }}
                >
                  <Field label={strings.credentialLabel} name="label" value={task.label} onChange={props.onLabelChange} autoFocus disabled={props.busy} />
                  <button data-kc-part="submit" type="submit" disabled={props.busy || task.label.trim() === ''}>
                    {strings.save}
                  </button>
                  <button data-kc-part="cancel" type="button" onClick={props.onCancel}>
                    {strings.cancel}
                  </button>
                </form>
              ) : (
                <>
                  <span data-kc-part="item-title">{name}</span>
                  {c.createdDate !== undefined && <span data-kc-part="item-detail">{strings.addedOn(props.formatDate(c.createdDate))}</span>}
                  {removing ? (
                    <span data-kc-part="confirm" role="group">
                      <span data-kc-part="description">{strings.removeConfirm(name)}</span>
                      <button data-kc-part="danger" type="button" disabled={props.busy} onClick={props.onConfirm}>
                        {strings.remove}
                      </button>
                      <button data-kc-part="cancel" type="button" onClick={props.onCancel}>
                        {strings.cancel}
                      </button>
                    </span>
                  ) : (
                    <span data-kc-part="actions">
                      {single && type.updateAction && (
                        <button data-kc-part="secondary" type="button" onClick={() => props.onAction(type.updateAction!)}>
                          {strings.change}
                        </button>
                      )}
                      {!single && (
                        <button data-kc-part="secondary" type="button" onClick={() => props.onRename(c.id, c.userLabel ?? '')}>
                          {strings.rename}
                        </button>
                      )}
                      {type.removeable && (
                        <button data-kc-part="secondary" type="button" onClick={() => props.onRemove(c.id, name)}>
                          {strings.remove}
                        </button>
                      )}
                    </span>
                  )}
                </>
              )}
            </li>
          );
        })}
      </ul>
      {type.createAction && !(single && type.credentials.length > 0) && (
        <button data-kc-part="secondary" data-kc-action={type.createAction} type="button" onClick={() => props.onAction(type.createAction!)}>
          {strings.add}
        </button>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// <Sessions>

export interface SessionsProps extends AccountWidgetProps {
  /** Called after a session was signed out. */
  onChanged?: () => void;
}

function deviceName(device: Device, session: Device['sessions'][number]): string {
  const browser = session.browser ?? device.browser;
  const os = [device.os, device.osVersion].filter((x) => x && x !== 'Other' && x !== 'Unknown').join(' ');
  return [browser, os].filter((x) => x && x !== 'Other/Unknown').join(' · ') || device.device || 'Unknown device';
}

/** Where the user is signed in (devices and their sessions), with sign-out per session and "everywhere else". */
export function Sessions(props: SessionsProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useWidgetStrings(props.strings);
  const formatDate = props.formatDate ?? defaultFormatDate;
  const resource = useAccountResource(() => kc.account().devices());
  const [busy, setBusy] = useState<string | undefined>();
  const [taskError, setTaskError] = useState<unknown>(undefined);
  if (!isAuthenticated) return null;

  const signOut = async (key: string, action: () => Promise<void>) => {
    setBusy(key);
    setTaskError(undefined);
    try {
      await action();
      resource.reload();
      props.onChanged?.();
    } catch (error) {
      setTaskError(error);
    } finally {
      setBusy(undefined);
    }
  };

  const sessions = (resource.data ?? []).flatMap((device) => device.sessions.map((session) => ({ device, session })));
  sessions.sort((a, b) => Number(b.session.current) - Number(a.session.current) || (b.session.lastAccess ?? 0) - (a.session.lastAccess ?? 0));
  const others = sessions.some((s) => !s.session.current);

  return (
    <WidgetFrame widget="sessions" title={props.title ?? strings.sessionsTitle} className={props.className} strings={strings} loading={resource.loading} error={resource.error} reload={resource.reload}>
      {taskError !== undefined && (
        <p data-kc-part="error" role="alert">
          {describeError(strings, taskError)}
        </p>
      )}
      <ul data-kc-part="list">
        {sessions.map(({ device, session }) => (
          <li key={session.id} data-kc-part="item" data-kc-session={session.id} data-kc-current={session.current ? '' : undefined}>
            <span data-kc-part="item-title">{deviceName(device, session)}</span>
            {session.current && <span data-kc-part="badge">{strings.thisDevice}</span>}
            {session.ipAddress && <span data-kc-part="item-detail">{session.ipAddress}</span>}
            {session.lastAccess !== undefined && <span data-kc-part="item-detail">{strings.lastActive(formatDate(session.lastAccess))}</span>}
            {session.clients.length > 0 && (
              <span data-kc-part="item-detail">{session.clients.map((c) => c.clientName || c.clientId).join(', ')}</span>
            )}
            {!session.current && (
              <button data-kc-part="secondary" type="button" disabled={busy !== undefined} onClick={() => void signOut(session.id, () => kc.account().signOutSession(session.id))}>
                {strings.signOutSession}
              </button>
            )}
          </li>
        ))}
      </ul>
      {others && (
        <button data-kc-part="danger" type="button" disabled={busy !== undefined} onClick={() => void signOut('*', () => kc.account().signOutOtherSessions())}>
          {strings.signOutOtherSessions}
        </button>
      )}
    </WidgetFrame>
  );
}

// ---------------------------------------------------------------------------------------------
// <OrganizationSwitcher>

export interface OrganizationSwitcherProps extends AccountWidgetProps {
  /** Called after the active organization changed (the tokens already carry it). */
  onSwitched?: (organization: Organization) => void;
}

/**
 * The user's organizations (Phase Two's keycloak-orgs extension) with the active one; switching
 * refreshes the tokens so the `active_organization` claim follows. Renders nothing for a user
 * without organizations, or when the extension is not installed (or not reachable).
 */
export function OrganizationSwitcher(props: OrganizationSwitcherProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useWidgetStrings(props.strings);
  const resource = useAccountResource(async () => {
    const orgs = kc.organizations();
    const [mine, activeId] = await Promise.all([orgs.mine(), orgs.activeId()]);
    return { mine, activeId };
  });
  const id = `kc${useId().replace(/:/g, '')}-organization`;
  const [switching, setSwitching] = useState(false);
  const [taskError, setTaskError] = useState<unknown>(undefined);
  if (!isAuthenticated) return null;
  // Not installed or no organizations: nothing to switch. Without keycloak-orgs the endpoint is a
  // 404, which a cross-origin page usually sees as a failed preflight (a network error).
  if (resource.error instanceof NativeAuthError && (resource.error.statusCode === 404 || resource.error.isNetworkError)) return null;
  if (resource.data !== undefined && resource.data.mine.length === 0) return null;

  const switchTo = async (orgId: string) => {
    const org = resource.data?.mine.find((o) => o.id === orgId);
    if (org === undefined) return;
    setSwitching(true);
    setTaskError(undefined);
    try {
      await kc.organizations().switchTo(orgId);
      resource.reload();
      props.onSwitched?.(org);
    } catch (error) {
      setTaskError(error);
    } finally {
      setSwitching(false);
    }
  };

  return (
    <WidgetFrame widget="organization-switcher" title={props.title === undefined ? null : props.title} className={props.className} strings={strings} loading={resource.loading} error={resource.error} reload={resource.reload}>
      {resource.data !== undefined && (
        <div data-kc-part="field" data-kc-field="organization">
          <label data-kc-part="label" htmlFor={id}>
            {strings.activeOrganization}
          </label>
          <select data-kc-part="input" id={id} value={resource.data.activeId ?? ''} disabled={switching} onChange={(e) => void switchTo(e.target.value)}>
            {resource.data.activeId === undefined && (
              <option value="" disabled>
                {strings.noOrganization}
              </option>
            )}
            {resource.data.mine.map((o) => (
              <option key={o.id} value={o.id}>
                {o.displayName || o.name}
              </option>
            ))}
          </select>
        </div>
      )}
      {taskError !== undefined && (
        <p data-kc-part="error" role="alert">
          {describeError(strings, taskError)}
        </p>
      )}
    </WidgetFrame>
  );
}
