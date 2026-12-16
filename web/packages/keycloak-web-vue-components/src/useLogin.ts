import { onMounted, onScopeDispose, ref, shallowRef, type Ref, type ShallowRef } from 'vue';
import { LoginController, type LoginControllerOptions, type LoginState } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';

export interface UseLoginResult {
  controller: LoginController;
  /** The controller's state, replaced on every change. */
  state: Readonly<ShallowRef<LoginState>>;
}

/**
 * A `LoginController` for this component, started when it mounts and disposed with it, plus its
 * state as a ref. The building block of `<SignIn>`, `<StepUp>` and `<RequiredAction>`, and of any
 * login UI you build yourself. `options.onResult` is read when the result arrives, so it may change.
 */
export function useLogin(options: LoginControllerOptions = {}): UseLoginResult {
  const { kc } = useKeycloak();
  const controller = new LoginController(kc, { ...options, onResult: (r) => options.onResult?.(r) });
  const state = shallowRef(controller.getSnapshot());
  const unsubscribe = controller.subscribe(() => {
    state.value = controller.getSnapshot();
  });
  onMounted(() => {
    void controller.start();
    controller.resume();
  });
  onScopeDispose(() => {
    unsubscribe();
    controller.dispose();
  });
  return { controller, state };
}

/** The `native_flow`s the realm allows (metadata `flows_supported`), `['login']` until known. */
export function useFlowsSupported(): Readonly<Ref<string[]>> {
  const { kc } = useKeycloak();
  const flows = ref<string[]>(['login']);
  let active = true;
  onMounted(() => {
    kc.metadata()
      .then((m) => {
        if (active) flows.value = m.flowsSupported;
      })
      .catch(() => {});
  });
  onScopeDispose(() => {
    active = false;
  });
  return flows;
}
