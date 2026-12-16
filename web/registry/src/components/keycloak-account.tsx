import { useCallback, useEffect, useId, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { CircleAlertIcon, KeyRoundIcon, Loader2Icon, MonitorSmartphoneIcon } from 'lucide-react';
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
  type LoginStrings,
  type Organization,
  type ProfileAttributeMetadata,
} from '@p2-inc/keycloak-web';
import { useKeycloak, useKeycloakContext } from '@p2-inc/keycloak-web-react';
import { NativeSelect, TextField } from '@/components/keycloak-challenges';
import { RequiredAction, StepUp } from '@/components/keycloak-sign-in';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { Textarea } from '@/components/ui/textarea';
import { cn } from '@/lib/utils';

/*
 * Account self-service for Keycloak, styled with shadcn/ui: the signed-in user's profile, sign-in
 * methods, devices and organization, on Keycloak's account REST API (and Phase Two's keycloak-orgs
 * for organizations). Each widget renders nothing while nobody is signed in. This file is yours.
 */

export interface AccountWidgetProps {
  /** Replaces some strings for this widget only. */
  strings?: Partial<LoginStrings>;
  /** Heading of the widget; `null` hides it. */
  title?: ReactNode;
  description?: ReactNode;
  /** Formats dates (epoch milliseconds). Default: the browser's locale. */
  formatDate?: (epochMillis: number) => string;
  className?: string;
}

function useStrings(override: Partial<LoginStrings> | undefined): LoginStrings {
  const { strings } = useKeycloakContext();
  return useMemo(() => ({ ...strings, ...override }), [strings, override]);
}

/** Loads `load()` while signed in, with `reload`. */
function useAccountResource<T>(load: () => Promise<T>) {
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAuthenticated, generation]);
  const reload = useCallback(() => setGeneration((g) => g + 1), []);
  return { ...state, reload };
}

function ErrorAlert({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <Alert variant="destructive">
      <CircleAlertIcon />
      <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
        <span>{children}</span>
        {action}
      </AlertDescription>
    </Alert>
  );
}

/** The widget heading: the default when `title` is not given, none when it is `null`. */
function titleOr(title: ReactNode | undefined, fallback: ReactNode): ReactNode {
  return title === undefined ? fallback : title;
}

function WidgetCard(props: {
  widget: string;
  title: ReactNode;
  description?: ReactNode;
  className?: string | undefined;
  strings: LoginStrings;
  loading: boolean;
  error: unknown;
  reload: () => void;
  children: ReactNode;
}) {
  return (
    <Card className={cn('w-full', props.className)} data-kc-widget={props.widget} aria-busy={props.loading}>
      {props.title !== null && (
        <CardHeader>
          <CardTitle>{props.title}</CardTitle>
          {props.description && <CardDescription>{props.description}</CardDescription>}
        </CardHeader>
      )}
      <CardContent className="grid gap-4">
        {props.error !== undefined && (
          <ErrorAlert
            action={
              <Button type="button" size="sm" variant="outline" onClick={props.reload}>
                {props.strings.retry}
              </Button>
            }
          >
            {describeError(props.strings, props.error)}
          </ErrorAlert>
        )}
        {props.loading && props.error === undefined && (
          <p className="text-muted-foreground flex items-center gap-2 text-sm" role="status">
            <Loader2Icon className="size-4 animate-spin" />
            {props.strings.loading}
          </p>
        )}
        {props.children}
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------------------------
// <Profile>

export interface ProfileProps extends AccountWidgetProps {
  /** Called after Keycloak accepted the changes. */
  onSaved?: (profile: AccountProfile) => void;
}

/** The user's profile as the realm's declarative user profile defines it; Keycloak validates on save. */
export function Profile(props: ProfileProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useStrings(props.strings);
  const resource = useAccountResource(() => kc.account().profile());
  const [saved, setSaved] = useState<AccountProfile | undefined>();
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
    try {
      await kc.account().updateProfile(profileUpdate(profile, values));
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
  const message = (m: KeycloakMessage[] | undefined) => fieldMessage(strings, m);
  const formError = message(errors['']);

  return (
    <WidgetCard widget="profile" title={titleOr(props.title, strings.profileTitle)} description={props.description} className={props.className} strings={strings} loading={resource.loading} error={resource.error} reload={resource.reload}>
      {profile !== undefined && (
        <form className="grid gap-4" onSubmit={(e) => void save(e)} noValidate>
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
          {formError && <ErrorAlert>{formError}</ErrorAlert>}
          {saveError !== undefined && <ErrorAlert>{describeError(strings, saveError)}</ErrorAlert>}
          {Object.keys(errors).length > 0 && !formError && <ErrorAlert>{errorMessage(strings, 'invalid_profile')}</ErrorAlert>}
          <div className="flex items-center gap-3">
            <Button type="submit" disabled={status === 'saving'}>
              {status === 'saving' && <Loader2Icon className="animate-spin" />}
              {strings.save}
            </Button>
            {status === 'saved' && (
              <p className="text-muted-foreground text-sm" role="status">
                {strings.saved}
              </p>
            )}
          </div>
        </form>
      )}
    </WidgetCard>
  );
}

function ProfileField(props: {
  metadata: ProfileAttributeMetadata;
  label: string;
  values: string[];
  onChange: (values: string[]) => void;
  error?: string | undefined;
  disabled: boolean;
}) {
  const { metadata: m } = props;
  const id = `kc${useId().replace(/:/g, '')}-${m.name}`;
  const disabled = props.disabled || m.readOnly;
  const single = props.values[0] ?? '';
  const kind = profileFieldKind(m);
  const set = (v: string) => props.onChange(v === '' ? [] : [v]);
  if (kind === 'input') {
    return (
      <TextField
        label={props.label}
        name={m.name}
        type={attributeInputType(m.inputType, m.name)}
        value={single}
        onValueChange={set}
        autoComplete={attributeAutocomplete(m.name)}
        disabled={disabled}
        error={props.error}
      />
    );
  }
  const invalid = props.error ? true : undefined;
  return (
    <div className="grid gap-2" data-invalid={invalid ? '' : undefined}>
      {kind === 'multiselect' ? (
        <fieldset className="grid gap-2" aria-invalid={invalid}>
          <legend className="mb-2 text-sm leading-none font-medium">{props.label}</legend>
          {m.options.map((o) => (
            <Label key={o} className="font-normal">
              <Checkbox
                checked={props.values.includes(o)}
                disabled={disabled}
                onCheckedChange={(checked) => props.onChange(checked === true ? [...props.values, o] : props.values.filter((v) => v !== o))}
              />
              {o}
            </Label>
          ))}
        </fieldset>
      ) : (
        <>
          <Label htmlFor={id}>{props.label}</Label>
          {kind === 'textarea' ? (
            <Textarea id={id} name={m.name} value={single} disabled={disabled} aria-invalid={invalid} onChange={(e) => set(e.target.value)} />
          ) : (
            <NativeSelect id={id} name={m.name} value={single} disabled={disabled} required={m.required} aria-invalid={invalid} onChange={(e) => set(e.target.value)}>
              {!m.required && <option value="" />}
              {m.options.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </NativeSelect>
          )}
        </>
      )}
      {props.error && (
        <p role="alert" className="text-destructive text-sm">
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

export interface CredentialsProps extends AccountWidgetProps {
  /** Seconds since sign-in after which removing a credential first asks the user to confirm it's them. Default 300. */
  maxAuthAge?: number;
  /** Credential types to leave out (`['password']`, …). */
  hiddenTypes?: string[];
  /** Called after any change (added, renamed, removed). */
  onChanged?: () => void;
  /** The label of a passkey added here. Default: Keycloak names it after the authenticator. */
  passkeyLabel?: string;
}

/**
 * How the user signs in: password, authenticator apps, passkeys, recovery codes… with add, change,
 * rename and remove. Adding runs Keycloak's required action in place; a passkey uses the browser's
 * passkey dialog. Removing asks to confirm and, after `maxAuthAge`, to confirm it's you first.
 */
export function Credentials(props: CredentialsProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useStrings(props.strings);
  const formatDate = props.formatDate ?? formatDateTime;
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

  const card = (children: ReactNode) => (
    <Card className={cn('w-full', props.className)} data-kc-widget="credentials">
      <CardContent>{children}</CardContent>
    </Card>
  );
  if (task?.kind === 'action') {
    return card(
      <RequiredAction
        bare
        alias={task.alias}
        title={task.title}
        {...(props.strings && { strings: props.strings })}
        onResult={(r) => finish(r.kind === 'authorized' && r.kcActionStatus === 'success')}
      />
    );
  }
  if (stepUp && (task?.kind === 'remove' || task?.kind === 'passkey')) {
    return card(
      <StepUp
        bare
        maxAge={0}
        {...(props.strings && { strings: props.strings })}
        onResult={(r) => {
          setStepUp(false);
          if (r.kind === 'authorized') void run(task);
          else finish(false);
        }}
      />
    );
  }

  const types = visibleCredentialTypes(resource.data ?? [], props.hiddenTypes);
  return (
    <WidgetCard widget="credentials" title={titleOr(props.title, strings.credentialsTitle)} description={props.description} className={props.className} strings={strings} loading={resource.loading} error={resource.error} reload={resource.reload}>
      {taskError !== undefined && <ErrorAlert>{describeError(strings, taskError)}</ErrorAlert>}
      {types.map((type, index) => (
        <div key={type.type} className="grid gap-4">
          {index > 0 && <Separator />}
          <CredentialTypeView
            type={type}
            strings={strings}
            formatDate={formatDate}
            task={task}
            confirming={confirming}
            busy={busy}
            onAction={(alias) =>
              PASSKEY_CREDENTIAL_TYPES.has(type.type) ? void run({ kind: 'passkey' }) : setTask({ kind: 'action', alias, title: keycloakMessage(strings, type.displayName) })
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
        </div>
      ))}
    </WidgetCard>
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
  const single = isSingleCredentialType(type);
  const canAdd = type.createAction && !(single && type.credentials.length > 0);
  return (
    <section className="grid gap-3" data-kc-credential-type={type.type}>
      <div className="flex items-start justify-between gap-4">
        <div className="grid gap-1">
          <h3 className="text-sm font-medium">{typeName}</h3>
          {type.helpText && <p className="text-muted-foreground text-sm">{keycloakMessage(strings, type.helpText)}</p>}
        </div>
        {canAdd && (
          <Button type="button" size="sm" variant="outline" onClick={() => props.onAction(type.createAction!)}>
            {strings.add}
          </Button>
        )}
      </div>
      {type.credentials.length > 0 && (
        <ul className="divide-y rounded-md border">
          {type.credentials.map((c) => {
            const name = c.userLabel || typeName;
            const renaming = task?.kind === 'rename' && task.id === c.id;
            const removing = task?.kind === 'remove' && task.id === c.id && props.confirming;
            return (
              <li key={c.id} className="flex flex-wrap items-center gap-3 p-3" data-kc-credential={c.id}>
                {renaming ? (
                  <form
                    className="grid w-full gap-3"
                    onSubmit={(e) => {
                      e.preventDefault();
                      props.onConfirm();
                    }}
                  >
                    <TextField label={strings.credentialLabel} name="label" value={task.label} onValueChange={props.onLabelChange} autoFocus disabled={props.busy} />
                    <div className="flex gap-2">
                      <Button type="submit" size="sm" disabled={props.busy || task.label.trim() === ''}>
                        {strings.save}
                      </Button>
                      <Button type="button" size="sm" variant="ghost" onClick={props.onCancel}>
                        {strings.cancel}
                      </Button>
                    </div>
                  </form>
                ) : (
                  <>
                    <KeyRoundIcon className="text-muted-foreground size-4 shrink-0" />
                    <div className="grid min-w-0 flex-1 gap-0.5">
                      <span className="truncate text-sm font-medium">{name}</span>
                      {c.createdDate !== undefined && <span className="text-muted-foreground text-xs">{strings.addedOn(props.formatDate(c.createdDate))}</span>}
                    </div>
                    {removing ? (
                      <div className="flex w-full flex-wrap items-center justify-end gap-2 sm:w-auto" role="group">
                        <span className="text-muted-foreground text-sm">{strings.removeConfirm(name)}</span>
                        <Button type="button" size="sm" variant="destructive" disabled={props.busy} onClick={props.onConfirm}>
                          {strings.remove}
                        </Button>
                        <Button type="button" size="sm" variant="ghost" onClick={props.onCancel}>
                          {strings.cancel}
                        </Button>
                      </div>
                    ) : (
                      <div className="flex gap-1">
                        {single && type.updateAction && (
                          <Button type="button" size="sm" variant="ghost" onClick={() => props.onAction(type.updateAction!)}>
                            {strings.change}
                          </Button>
                        )}
                        {!single && (
                          <Button type="button" size="sm" variant="ghost" onClick={() => props.onRename(c.id, c.userLabel ?? '')}>
                            {strings.rename}
                          </Button>
                        )}
                        {type.removeable && (
                          <Button type="button" size="sm" variant="ghost" className="text-destructive" onClick={() => props.onRemove(c.id, name)}>
                            {strings.remove}
                          </Button>
                        )}
                      </div>
                    )}
                  </>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------------------------
// <Sessions>

export interface SessionsProps extends AccountWidgetProps {
  /** Called after a session was signed out. */
  onChanged?: () => void;
}

/** Where the user is signed in, with sign-out per session and "everywhere else". */
export function Sessions(props: SessionsProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useStrings(props.strings);
  const formatDate = props.formatDate ?? formatDateTime;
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
  const sessions = sessionEntries(resource.data ?? []);
  const others = sessions.some((s) => !s.session.current);

  return (
    <WidgetCard widget="sessions" title={titleOr(props.title, strings.sessionsTitle)} description={props.description} className={props.className} strings={strings} loading={resource.loading} error={resource.error} reload={resource.reload}>
      {taskError !== undefined && <ErrorAlert>{describeError(strings, taskError)}</ErrorAlert>}
      {sessions.length > 0 && (
        <ul className="divide-y rounded-md border">
          {sessions.map((entry) => {
            const { session } = entry;
            const details = [session.ipAddress, session.lastAccess !== undefined ? strings.lastActive(formatDate(session.lastAccess)) : undefined].filter(Boolean).join(' · ');
            return (
              <li key={session.id} className="flex items-center gap-3 p-3" data-kc-session={session.id}>
                <MonitorSmartphoneIcon className="text-muted-foreground size-4 shrink-0" />
                <div className="grid min-w-0 flex-1 gap-0.5">
                  <span className="flex items-center gap-2 text-sm font-medium">
                    <span className="truncate">{deviceName(entry)}</span>
                    {session.current && <Badge variant="secondary">{strings.thisDevice}</Badge>}
                  </span>
                  {details && <span className="text-muted-foreground text-xs">{details}</span>}
                  {session.clients.length > 0 && <span className="text-muted-foreground truncate text-xs">{session.clients.map((c) => c.clientName || c.clientId).join(', ')}</span>}
                </div>
                {!session.current && (
                  <Button type="button" size="sm" variant="ghost" disabled={busy !== undefined} onClick={() => void signOut(session.id, () => kc.account().signOutSession(session.id))}>
                    {strings.signOutSession}
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {others && (
        <div>
          <Button type="button" variant="destructive" disabled={busy !== undefined} onClick={() => void signOut('*', () => kc.account().signOutOtherSessions())}>
            {busy === '*' && <Loader2Icon className="animate-spin" />}
            {strings.signOutOtherSessions}
          </Button>
        </div>
      )}
    </WidgetCard>
  );
}

// ---------------------------------------------------------------------------------------------
// <OrganizationSwitcher>

export interface OrganizationSwitcherProps {
  strings?: Partial<LoginStrings>;
  /** Called after the active organization changed (the tokens already carry it). */
  onSwitched?: (organization: Organization) => void;
  className?: string;
}

/**
 * The user's organizations (Phase Two's keycloak-orgs) as a select, for a header or a sidebar.
 * Switching refreshes the tokens so `active_organization` follows. Renders nothing without
 * organizations or without the extension.
 */
export function OrganizationSwitcher(props: OrganizationSwitcherProps) {
  const { kc, isAuthenticated } = useKeycloak();
  const strings = useStrings(props.strings);
  const resource = useAccountResource(async () => {
    const orgs = kc.organizations();
    const [mine, activeId] = await Promise.all([orgs.mine(), orgs.activeId()]);
    return { mine, activeId };
  });
  const id = `kc${useId().replace(/:/g, '')}-organization`;
  const [switching, setSwitching] = useState(false);
  const [taskError, setTaskError] = useState<unknown>(undefined);
  if (!isAuthenticated || organizationsUnavailable(resource.error)) return null;
  if (resource.data === undefined || resource.data.mine.length === 0) return null;
  const { mine, activeId } = resource.data;

  const switchTo = async (orgId: string) => {
    const org = mine.find((o) => o.id === orgId);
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
    <div className={cn('grid gap-2', props.className)} data-kc-widget="organization-switcher">
      <Label htmlFor={id} className="sr-only">
        {strings.activeOrganization}
      </Label>
      <NativeSelect id={id} value={activeId ?? ''} disabled={switching} onChange={(e) => void switchTo(e.target.value)}>
        {activeId === undefined && (
          <option value="" disabled>
            {strings.noOrganization}
          </option>
        )}
        {mine.map((o) => (
          <option key={o.id} value={o.id}>
            {o.displayName || o.name}
          </option>
        ))}
      </NativeSelect>
      {taskError !== undefined && (
        <p role="alert" className="text-destructive text-sm">
          {describeError(strings, taskError)}
        </p>
      )}
    </div>
  );
}

