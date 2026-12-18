import { useCallback, useMemo, useState, type ComponentType, type ReactNode } from 'react';
import { CircleAlertIcon, ExternalLinkIcon, Loader2Icon, RotateCcwIcon } from 'lucide-react';
import {
  alternativeChallenges,
  errorMessage,
  failureMessage,
  showsAccountLinks,
  type Challenge,
  type ChallengeAnswer,
  type LoginControllerOptions,
  type LoginParameters,
  type LoginResult,
  type LoginState,
  type LoginStrings,
  type StepUpRequest,
} from '@p2-inc/keycloak-web';
import { StepUpBoundary, useFlowsSupported, useKeycloakContext, useLogin, type ChallengeComponents, type ChallengeProps } from '@p2-inc/keycloak-web-react';
import { challengeComponents } from '@/components/keycloak-challenges';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog';
import { cn } from '@/lib/utils';

/*
 * Sign-in, sign-up, password reset, step-up and app-initiated actions for Keycloak, styled with
 * shadcn/ui. The flow comes from Keycloak (@p2-inc/keycloak-web-react's `useLogin`): change it in
 * the admin console and these screens follow. This file is yours to edit.
 */

export interface LoginCardProps {
  /** Heading; defaults to "Sign in", or the view's own title. `null` hides it. */
  title?: ReactNode;
  /** Replaces some strings for this component only. */
  strings?: Partial<LoginStrings>;
  /** Replaces the component of some challenge types. */
  components?: Partial<ChallengeComponents>;
  /** Called once with the outcome. Authorized credentials are already stored. */
  onResult?: (result: LoginResult) => void;
  /** Run the passkey prompt as soon as a passkey is offered. */
  autoSelectPasskey?: boolean;
  /** Offer discoverable passkeys in the username field's autofill. Default `true`. */
  passkeyAutofill?: boolean;
  /** Show a cancel button. Default: on for step-ups and actions, off for a sign-in. */
  showCancel?: boolean;
  /** Render the content without the card around it (inside a dialog, or your own layout). */
  bare?: boolean;
  /** Rendered under the card's content, e.g. links to other views; a function receives the login state. */
  footer?: ReactNode | ((state: LoginState) => ReactNode);
  className?: string;
}

function LoginCard(props: LoginCardProps & { options: LoginControllerOptions }) {
  const context = useKeycloakContext();
  const strings = useMemo(() => ({ ...context.strings, ...props.strings }), [context.strings, props.strings]);
  const { controller, state } = useLogin({
    ...props.options,
    ...(props.autoSelectPasskey !== undefined && { autoSelectPasskey: props.autoSelectPasskey }),
    ...(props.passkeyAutofill !== undefined && { passkeyAutofill: props.passkeyAutofill }),
    ...(props.onResult && { onResult: props.onResult }),
  });
  const components = useMemo(() => ({ ...challengeComponents, ...props.components }), [props.components]);
  const submit = useCallback(
    (answer: ChallengeAnswer) => {
      const phase = controller.state.phase;
      return phase.kind === 'challenges' ? controller.submit(answer, phase.selected) : Promise.resolve();
    },
    [controller]
  );

  const phase = state.phase;
  let alternatives: Challenge[] = [];
  let challengeView: ReactNode = null;
  if (phase.kind === 'challenges') {
    const Component = components[phase.selected.type] as ComponentType<ChallengeProps>;
    challengeView = (
      <Component
        key={`${phase.selected.id}:${phase.selected.wireType}`}
        challenge={phase.selected as ChallengeProps['challenge']}
        challenges={phase.challenges}
        context={phase.context}
        controller={controller}
        strings={strings}
        isSubmitting={state.isSubmitting}
        verifying={state.verifying === true}
        submit={submit}
      />
    );
    alternatives = alternativeChallenges(phase);
  }
  const name = phase.kind === 'challenges' ? (phase.context.displayName ?? phase.context.username) : undefined;
  const failure = failureMessage(strings, phase);
  const showCancel = (props.showCancel ?? props.options.mode?.kind !== 'login') && phase.kind !== 'finished' && !(phase.kind === 'challenges' && phase.selected.skippable);

  const content = (
    <div className="grid gap-4">
      {state.messageCode && (
        <Alert variant="destructive">
          <CircleAlertIcon />
          <AlertDescription>{errorMessage(strings, state.messageCode, state.message)}</AlertDescription>
        </Alert>
      )}
      {phase.kind === 'starting' && (
        <p className="text-muted-foreground flex items-center gap-2 text-sm" role="status">
          <Loader2Icon className="size-4 animate-spin" />
          {strings.contactingServer}
        </p>
      )}
      {failure !== undefined && (
        <>
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertDescription>{failure}</AlertDescription>
          </Alert>
          <Button type="button" className="w-full" data-kc-action="retry" onClick={() => void controller.restart()}>
            <RotateCcwIcon />
            {strings.retry}
          </Button>
        </>
      )}
      {challengeView}
      {phase.kind === 'redirectToWeb' && (
        <div className="grid gap-4" data-kc-challenge="redirect_to_web">
          <p className="text-muted-foreground text-sm">{strings.completeInPopup}</p>
          <Button type="button" className="w-full" disabled={state.isSubmitting} onClick={() => void controller.openBrowser()}>
            <ExternalLinkIcon />
            {strings.openWindow}
          </Button>
        </div>
      )}
      {alternatives.length > 0 && (
        <div className="grid gap-2" role="group" aria-label={strings.tryAnotherWay}>
          <div className="text-muted-foreground flex items-center gap-3 text-xs uppercase">
            <span className="bg-border h-px flex-1" />
            {strings.tryAnotherWay}
            <span className="bg-border h-px flex-1" />
          </div>
          {alternatives.map((c) => (
            <Button key={`${c.id}:${c.wireType}`} type="button" variant="ghost" className="w-full" disabled={state.isSubmitting} onClick={() => controller.select(c)}>
              {c.label ?? strings.alternative(c.wireType)}
            </Button>
          ))}
        </div>
      )}
      {showCancel && (
        <Button type="button" variant="ghost" className="w-full" onClick={() => void controller.cancel()}>
          {strings.cancel}
        </Button>
      )}
    </div>
  );
  const title = props.title ?? strings.signIn;
  const description = name ? strings.signingInAs(name) : undefined;
  const footer = typeof props.footer === 'function' ? props.footer(state) : props.footer;

  if (props.bare) {
    return (
      <div className={cn('grid gap-4', props.className)} data-kc-phase={phase.kind} aria-busy={state.isSubmitting}>
        {props.title !== null && <h2 className="text-lg leading-none font-semibold">{title}</h2>}
        {description && <p className="text-muted-foreground -mt-2 text-sm">{description}</p>}
        {content}
        {footer}
      </div>
    );
  }
  return (
    <Card className={cn('w-full max-w-sm', props.className)} data-kc-phase={phase.kind} aria-busy={state.isSubmitting}>
      {(props.title !== null || description) && (
        <CardHeader>
          {props.title !== null && <CardTitle className="text-xl">{title}</CardTitle>}
          {description && <CardDescription>{description}</CardDescription>}
        </CardHeader>
      )}
      <CardContent>{content}</CardContent>
      {footer && <CardFooter className="flex-col gap-2">{footer}</CardFooter>}
    </Card>
  );
}

const withParameters = (parameters: LoginParameters | undefined) => (parameters ? { parameters } : {});

export interface SignInProps extends LoginCardProps {
  parameters?: LoginParameters;
  /** Offer "Create an account" and "Forgot password?" when the realm allows them. Default `true`. */
  links?: boolean;
}

/** The sign-in card. With `links`, it switches to sign-up and "forgot password" in place. */
export function SignIn({ links = true, parameters, ...props }: SignInProps) {
  const flows = useFlowsSupported();
  const { strings: contextStrings } = useKeycloakContext();
  const strings = { ...contextStrings, ...props.strings };
  const [mode, setMode] = useState<'login' | 'registration' | 'resetPassword'>('login');
  const link = (label: string, to: typeof mode) => (
    <Button key={to} type="button" variant="link" size="sm" className="h-auto p-0" onClick={() => setMode(to)}>
      {label}
    </Button>
  );
  // On the screens that identify the user; not while choosing an organization or waiting for a link.
  const footer = (state: LoginState) =>
    links && (mode !== 'login' || showsAccountLinks(state.phase)) ? (
      <div className="text-muted-foreground flex w-full flex-wrap justify-between gap-2 text-sm">
        {mode === 'login' && flows.includes('reset_credentials') && link(strings.forgotPassword, 'resetPassword')}
        {mode === 'login' && flows.includes('registration') && link(strings.createAccount, 'registration')}
        {mode !== 'login' && link(strings.backToSignIn, 'login')}
      </div>
    ) : undefined;
  const title = mode === 'registration' ? strings.signUpTitle : mode === 'resetPassword' ? strings.resetPasswordTitle : props.title;
  return <LoginCard key={mode} {...props} title={title} showCancel={false} footer={footer} options={{ mode: { kind: mode, ...withParameters(parameters) } }} />;
}

/** New-user registration on its own: the realm's user profile and a password. */
export function SignUp({ parameters, ...props }: LoginCardProps & { parameters?: LoginParameters }) {
  const { strings } = useKeycloakContext();
  return <LoginCard title={strings.signUpTitle} {...props} options={{ mode: { kind: 'registration', ...withParameters(parameters) } }} />;
}

/** "Forgot password" on its own: username or email, an emailed code, a new password. */
export function ResetPassword({ parameters, ...props }: LoginCardProps & { parameters?: LoginParameters }) {
  const { strings } = useKeycloakContext();
  return <LoginCard title={strings.resetPasswordTitle} {...props} options={{ mode: { kind: 'resetPassword', ...withParameters(parameters) } }} />;
}

/** A step-up in the current session: asks for what `acrValues` still needs, or everything again with `maxAge: 0`. */
export function StepUp({ acrValues, maxAge, parameters, ...props }: LoginCardProps & { acrValues?: string; maxAge?: number; parameters?: LoginParameters }) {
  const { strings } = useKeycloakContext();
  const p: LoginParameters = { ...parameters, ...(acrValues !== undefined && { acrValues }), ...(maxAge !== undefined && { maxAge }) };
  return <LoginCard title={strings.confirmItsYou} {...props} options={{ mode: { kind: 'stepUp', parameters: p } }} />;
}

/**
 * An application-initiated action: `UPDATE_PASSWORD`, `VERIFY_EMAIL`,
 * `webauthn-register-passwordless`… `onResult` carries `kcActionStatus`.
 */
export function RequiredAction({ alias, parameters, ...props }: LoginCardProps & { alias: string; parameters?: LoginParameters }) {
  return <LoginCard {...props} options={{ mode: { kind: 'requiredAction', alias, ...withParameters(parameters) } }} />;
}

/**
 * Lets `kc.fetch` step up: when your API answers RFC 9470 `insufficient_user_authentication`, a
 * dialog asks for the stronger sign-in and the request is retried. Put it around your app, inside
 * `<KeycloakProvider>`.
 */
export function StepUpDialog({ children }: { children: ReactNode }) {
  return <StepUpBoundary renderStepUp={(request, done) => <StepUpDialogContent request={request} done={done} />}>{children}</StepUpBoundary>;
}

function StepUpDialogContent({ request, done }: { request: StepUpRequest; done: (ok: boolean) => void }) {
  const { strings } = useKeycloakContext();
  return (
    <Dialog open onOpenChange={(open) => !open && done(false)}>
      <DialogContent>
        <DialogTitle className="sr-only">{strings.confirmItsYou}</DialogTitle>
        <StepUp
          bare
          {...(request.acrValues !== undefined && { acrValues: request.acrValues })}
          {...(request.maxAge !== undefined && { maxAge: request.maxAge })}
          onResult={(r) => done(r.kind === 'authorized')}
        />
      </DialogContent>
    </Dialog>
  );
}
