/** @jsxImportSource vue */
import {
  computed,
  defineComponent,
  Fragment,
  h,
  onBeforeUnmount,
  onMounted,
  ref,
  shallowRef,
  Teleport,
  type Component,
  type PropType,
  type SlotsType,
  type VNode,
  type VNodeChild,
} from 'vue';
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
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { defaultChallengeComponents, type ChallengeComponents, type ChallengeProps, type ChallengeSlots } from './challenges';
import { useFlowsSupported, useLogin } from './useLogin';

/** The props every login view takes (`<SignIn>`, `<SignUp>`, `<ResetPassword>`, `<StepUp>`, `<RequiredAction>`). */
export interface LoginViewProps {
  /** Replaces the default component of some challenge types (a `#challenge-<type>` slot wins over it). */
  components?: Partial<ChallengeComponents>;
  /** Replaces some default strings for this component only. */
  strings?: Partial<LoginStrings>;
  /** Shown above the challenge: defaults to "Sign in" (or the view's own title); `null` hides it. Or use the `#title` slot. */
  title?: string | null;
  /** Run the passkey prompt as soon as a passkey is offered. Default `false`. */
  autoSelectPasskey?: boolean;
  /** Offer discoverable passkeys in the username field's autofill. Default `true`. */
  passkeyAutofill?: boolean;
  /** Show the cancel button. Default `true` for step-ups and actions, `false` for a login. */
  showCancel?: boolean;
}

/** What the default scoped slot gets when it replaces the built-in layout. */
export interface LoginRenderProps {
  controller: ReturnType<typeof useLogin>['controller'];
  state: LoginState;
  strings: LoginStrings;
  /** The component for the selected challenge, ready to render: `<component :is="challengeView" />`. */
  challengeView: VNode | null;
  /** The other entries of the set ("Try another way"). */
  alternatives: Challenge[];
}

/** The slots of every login view. */
export type LoginViewSlots = ChallengeSlots & {
  /** Replaces the built-in layout, with everything it would use. */
  default?: (props: LoginRenderProps) => VNode[];
  /** The heading's content. */
  title?: () => VNode[];
};

const loginViewProps = {
  components: Object as PropType<Partial<ChallengeComponents>>,
  strings: Object as PropType<Partial<LoginStrings>>,
  title: { type: String as PropType<string | null>, default: undefined },
  autoSelectPasskey: { type: Boolean, default: undefined },
  passkeyAutofill: { type: Boolean, default: undefined },
  showCancel: { type: Boolean, default: undefined },
};

const resultEmits = { result: (_result: LoginResult) => true };

function viewProps(props: LoginViewProps): LoginViewProps {
  return {
    components: props.components,
    strings: props.strings,
    title: props.title,
    autoSelectPasskey: props.autoSelectPasskey,
    passkeyAutofill: props.passkeyAutofill,
    showCancel: props.showCancel,
  };
}

/**
 * The challenge props a component declares, so a replacement that declares only `challenge` doesn't
 * get the rest as attributes on its root element. A component that declares none (a functional
 * component) gets them all, as its props.
 */
function declaredOnly(component: Component, all: ChallengeProps): Partial<ChallengeProps> {
  const declared = (component as { props?: readonly string[] | Record<string, unknown> }).props;
  if (declared === undefined) return all;
  const names = new Set(Array.isArray(declared) ? declared : Object.keys(declared));
  return Object.fromEntries(Object.entries(all).filter(([name]) => names.has(name)));
}

const LoginView = defineComponent({
  name: 'KcLoginView',
  inheritAttrs: false,
  props: {
    ...loginViewProps,
    options: { type: Object as PropType<LoginControllerOptions>, required: true },
    onResult: Function as PropType<(result: LoginResult) => void>,
    after: Function as PropType<(state: LoginState) => VNodeChild>,
  },
  slots: Object as SlotsType<LoginViewSlots>,
  setup(props, { slots, attrs }) {
    const context = useKeycloak();
    const strings = computed<LoginStrings>(() => ({ ...context.strings, ...props.strings }));
    const { controller, state } = useLogin({
      ...props.options,
      ...(props.autoSelectPasskey !== undefined && { autoSelectPasskey: props.autoSelectPasskey }),
      ...(props.passkeyAutofill !== undefined && { passkeyAutofill: props.passkeyAutofill }),
      onResult: (r) => props.onResult?.(r),
    });
    const submit = (answer: ChallengeAnswer) => {
      const phase = controller.state.phase;
      return phase.kind === 'challenges' ? controller.submit(answer, phase.selected) : Promise.resolve();
    };

    return () => {
      const current = state.value;
      const phase = current.phase;
      const s = strings.value;
      let challengeView: VNode | null = null;
      let alternatives: Challenge[] = [];
      if (phase.kind === 'challenges') {
        const challengeProps: ChallengeProps = {
          challenge: phase.selected,
          challenges: phase.challenges,
          context: phase.context,
          controller,
          strings: s,
          isSubmitting: current.isSubmitting,
          verifying: current.verifying === true,
          submit,
        };
        const key = `${phase.selected.id}:${phase.selected.wireType}`;
        const slot = (slots as Record<string, ((p: ChallengeProps) => VNode[]) | undefined>)[`challenge-${phase.selected.type}`];
        if (slot) {
          challengeView = h(Fragment, { key }, slot(challengeProps));
        } else {
          const component = (props.components?.[phase.selected.type] ?? defaultChallengeComponents[phase.selected.type]) as Component;
          challengeView = h(component, { key, ...declaredOnly(component, challengeProps) });
        }
        alternatives = alternativeChallenges(phase);
      }
      const after = props.after?.(current);
      if (slots.default) {
        return [slots.default({ controller, state: current, strings: s, challengeView, alternatives }), after];
      }

      const showCancel = props.showCancel ?? props.options.mode?.kind !== 'login';
      const failure = failureMessage(s, phase);
      const name = phase.kind === 'challenges' ? (phase.context.displayName ?? phase.context.username) : undefined;
      return [
        <div
          {...attrs}
          data-kc-root=""
          data-kc-phase={phase.kind}
          data-kc-submitting={current.isSubmitting ? '' : undefined}
          aria-busy={current.isSubmitting}
        >
          <div data-kc-part="header">
            {slots.title || props.title !== null ? <h2 data-kc-part="title">{slots.title ? slots.title() : (props.title ?? s.signIn)}</h2> : null}
            {name ? <p data-kc-part="subtitle">{s.signingInAs(name)}</p> : null}
          </div>
          {current.messageCode ? (
            <p data-kc-part="message" role="alert">
              {errorMessage(s, current.messageCode, current.message)}
            </p>
          ) : null}
          {phase.kind === 'starting' ? <p data-kc-part="status">{s.contactingServer}</p> : null}
          {failure !== undefined ? (
            <div data-kc-part="failure">
              <p data-kc-part="message" role="alert">
                {failure}
              </p>
              <button data-kc-part="submit" data-kc-action="retry" type="button" onClick={() => void controller.restart()}>
                {s.retry}
              </button>
            </div>
          ) : null}
          {challengeView}
          {phase.kind === 'redirectToWeb' ? (
            <div data-kc-part="form" data-kc-challenge="redirect_to_web">
              <p data-kc-part="description">{s.completeInPopup}</p>
              <button data-kc-part="submit" type="button" disabled={current.isSubmitting} onClick={() => void controller.openBrowser()}>
                {s.openWindow}
              </button>
            </div>
          ) : null}
          {alternatives.length > 0 ? (
            <div data-kc-part="alternatives" role="group" aria-label={s.tryAnotherWay}>
              <p data-kc-part="alternatives-title">{s.tryAnotherWay}</p>
              {alternatives.map((c) => (
                <button
                  key={`${c.id}:${c.wireType}`}
                  data-kc-part="alternative"
                  data-kc-challenge={c.wireType}
                  type="button"
                  disabled={current.isSubmitting}
                  onClick={() => controller.select(c)}
                >
                  {c.label ?? s.alternative(c.wireType)}
                </button>
              ))}
            </div>
          ) : null}
          {/* A skippable required action has its own "Not now"/"Cancel": don't show a second one. */}
          {showCancel && phase.kind !== 'finished' && !(phase.kind === 'challenges' && phase.selected.skippable) ? (
            <button data-kc-part="cancel" type="button" onClick={() => void controller.cancel()}>
              {s.cancel}
            </button>
          ) : null}
        </div>,
        after,
      ];
    };
  },
});

/**
 * The sign-in UI with no styles: semantic HTML and `data-kc-part` attributes to style, every
 * challenge type replaceable through `components` or a `#challenge-<type>` slot. Renders the flow
 * Keycloak sends; change the flow in the admin console and this follows without a release. With
 * `links`, it also switches to registration and "forgot password" in place.
 */
export const SignIn = defineComponent({
  name: 'SignIn',
  inheritAttrs: false,
  props: {
    ...loginViewProps,
    parameters: Object as PropType<LoginParameters>,
    /**
     * Offer "Create an account" and "Forgot password?" when the realm allows them (metadata
     * `flows_supported`). Default `true`; the views switch in place.
     */
    links: { type: Boolean, default: true },
  },
  emits: resultEmits,
  slots: Object as SlotsType<LoginViewSlots>,
  setup(props, { slots, attrs, emit }) {
    const flows = useFlowsSupported();
    const context = useKeycloak();
    const mode = ref<'login' | 'registration' | 'resetPassword'>('login');
    return () => {
      const strings: LoginStrings = { ...context.strings, ...props.strings };
      const parameters = props.parameters;
      const m = mode.value;
      const options: LoginControllerOptions =
        m === 'login' ? { mode: { kind: 'login', ...(parameters && { parameters }) } } : { mode: { kind: m, ...(parameters && { parameters }) } };
      const title = m === 'registration' ? strings.signUpTitle : m === 'resetPassword' ? strings.resetPasswordTitle : props.title;
      const after = (state: LoginState) =>
        props.links && (m !== 'login' || showsAccountLinks(state.phase)) ? (
          <div data-kc-part="links">
            {m === 'login' && flows.value.includes('reset_credentials') ? (
              <button data-kc-part="link" data-kc-link="reset-password" type="button" onClick={() => (mode.value = 'resetPassword')}>
                {strings.forgotPassword}
              </button>
            ) : null}
            {m === 'login' && flows.value.includes('registration') ? (
              <button data-kc-part="link" data-kc-link="sign-up" type="button" onClick={() => (mode.value = 'registration')}>
                {strings.createAccount}
              </button>
            ) : null}
            {m !== 'login' ? (
              <button data-kc-part="link" data-kc-link="sign-in" type="button" onClick={() => (mode.value = 'login')}>
                {strings.backToSignIn}
              </button>
            ) : null}
          </div>
        ) : null;
      return h(
        LoginView,
        { ...attrs, ...viewProps(props), key: m, title, showCancel: false, options, after, onResult: (r: LoginResult) => emit('result', r) },
        // The `#title` slot is the sign-in's heading; registration and reset keep their own.
        m === 'login' ? slots : { ...slots, title: undefined }
      );
    };
  },
});

function standalone(name: string, defaultTitle: (strings: LoginStrings) => string, kind: 'registration' | 'resetPassword') {
  return defineComponent({
    name,
    inheritAttrs: false,
    props: { ...loginViewProps, parameters: Object as PropType<LoginParameters> },
    emits: resultEmits,
    slots: Object as SlotsType<LoginViewSlots>,
    setup(props, { slots, attrs, emit }) {
      const context = useKeycloak();
      return () =>
        h(
          LoginView,
          {
            ...attrs,
            ...viewProps(props),
            title: props.title === undefined ? defaultTitle(context.strings) : props.title,
            options: { mode: { kind, ...(props.parameters && { parameters: props.parameters }) } },
            onResult: (r: LoginResult) => emit('result', r),
          },
          slots
        );
    },
  });
}

/** New-user registration on its own (spec/22 phase 3): the realm's user profile and a password. */
export const SignUp = standalone('SignUp', (s) => s.signUpTitle, 'registration');

/** "Forgot password" on its own (spec/22 phase 3): username or email, an emailed code, a new password. */
export const ResetPassword = standalone('ResetPassword', (s) => s.resetPasswordTitle, 'resetPassword');

/**
 * A step-up inside the current session (spec/03 §5): asks only for what `acrValues` still needs, or
 * every factor again with `maxAge: 0`.
 */
export const StepUp = defineComponent({
  name: 'StepUp',
  inheritAttrs: false,
  props: { ...loginViewProps, acrValues: String, maxAge: Number, parameters: Object as PropType<LoginParameters> },
  emits: resultEmits,
  slots: Object as SlotsType<LoginViewSlots>,
  setup(props, { slots, attrs, emit }) {
    return () => {
      const parameters: LoginParameters = {
        ...props.parameters,
        ...(props.acrValues !== undefined && { acrValues: props.acrValues }),
        ...(props.maxAge !== undefined && { maxAge: props.maxAge }),
      };
      return h(
        LoginView,
        {
          ...attrs,
          ...viewProps(props),
          showCancel: props.showCancel ?? true,
          options: { mode: { kind: 'stepUp', parameters } },
          onResult: (r: LoginResult) => emit('result', r),
        },
        slots
      );
    };
  },
});

/**
 * An application-initiated action (spec/21): `UPDATE_PASSWORD`, `VERIFY_EMAIL`,
 * `webauthn-register-passwordless`, `phasetwo-configure-pin`… The user proves who they are first when
 * the last authentication is too old; the `result` event carries `kcActionStatus`.
 */
export const RequiredAction = defineComponent({
  name: 'RequiredAction',
  inheritAttrs: false,
  props: { ...loginViewProps, alias: { type: String, required: true }, parameters: Object as PropType<LoginParameters> },
  emits: resultEmits,
  slots: Object as SlotsType<LoginViewSlots>,
  setup(props, { slots, attrs, emit }) {
    return () =>
      h(
        LoginView,
        {
          ...attrs,
          ...viewProps(props),
          showCancel: props.showCancel ?? true,
          options: { mode: { kind: 'requiredAction', alias: props.alias, ...(props.parameters && { parameters: props.parameters }) } },
          onResult: (r: LoginResult) => emit('result', r),
        },
        slots
      );
  },
});

/** What the `#step-up` slot of `<StepUpBoundary>` gets. */
export interface StepUpSlotProps {
  request: StepUpRequest;
  /** Call with `true` when the step-up succeeded (the request is retried), `false` otherwise. */
  done: (succeeded: boolean) => void;
}

const DialogStepUp = defineComponent({
  name: 'KcDialogStepUp',
  props: {
    request: { type: Object as PropType<StepUpRequest>, required: true },
    done: { type: Function as PropType<(ok: boolean) => void>, required: true },
  },
  setup(props) {
    const dialog = ref<HTMLDialogElement>();
    onMounted(() => {
      const el = dialog.value;
      if (el && typeof el.showModal === 'function' && !el.open) el.showModal();
    });
    return () => (
      <dialog ref={dialog} data-kc-part="step-up-dialog" onCancel={() => props.done(false)}>
        <StepUp
          {...(props.request.acrValues !== undefined && { acrValues: props.request.acrValues })}
          {...(props.request.maxAge !== undefined && { maxAge: props.request.maxAge })}
          onResult={(r: LoginResult) => props.done(r.kind === 'authorized')}
        />
      </dialog>
    );
  },
});

/**
 * Lets `kc.fetch` step up: when a resource server answers `insufficient_user_authentication`, this
 * shows a step-up for the requested level (a modal `<dialog>` with `<StepUp>`, teleported to `body`,
 * or the `#step-up="{ request, done }"` slot) and retries the request once it succeeded.
 */
export const StepUpBoundary = defineComponent({
  name: 'StepUpBoundary',
  slots: Object as SlotsType<{ default?: () => VNode[]; 'step-up'?: (props: StepUpSlotProps) => VNode[] }>,
  setup(_, { slots }) {
    const { kc } = useKeycloak();
    const pending = shallowRef<{ request: StepUpRequest; resolve: (ok: boolean) => void } | undefined>();
    onMounted(() => {
      kc.setStepUpHandler(
        (request) =>
          new Promise<boolean>((resolve) => {
            // One step-up at a time: a second request waits for the first's outcome.
            const current = pending.value;
            if (current !== undefined) {
              const previous = current.resolve;
              current.resolve = (ok) => {
                previous(ok);
                resolve(ok);
              };
              return;
            }
            pending.value = { request, resolve };
          })
      );
    });
    onBeforeUnmount(() => kc.setStepUpHandler(undefined));
    const done = (ok: boolean) => {
      const current = pending.value;
      pending.value = undefined;
      current?.resolve(ok);
    };
    return () => {
      const current = pending.value;
      const stepUpSlot = slots['step-up'];
      return [
        slots.default?.(),
        current === undefined
          ? null
          : stepUpSlot
            ? stepUpSlot({ request: current.request, done })
            : h(Teleport, { to: 'body' }, [h(DialogStepUp, { request: current.request, done })]),
      ];
    };
  },
});
