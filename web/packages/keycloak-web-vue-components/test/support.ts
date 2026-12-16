import { fireEvent, screen } from '@testing-library/dom';
import { mount, type VueWrapper } from '@vue/test-utils';
import { defineComponent, h, nextTick, type VNodeChild } from 'vue';
import type { KeycloakWeb } from '@p2-inc/keycloak-web';
import { createKeycloak, useKeycloak, type KeycloakVueOptions } from '@p2-inc/keycloak-web-vue';

const mounted: VueWrapper[] = [];

/** Mounts `render` in the document under `createKeycloak(kc)`, like `<KeycloakProvider kc={kc}>` in the React tests. */
export function renderWith(kc: KeycloakWeb, render: () => VNodeChild, options: KeycloakVueOptions = {}): VueWrapper {
  const wrapper = mount(defineComponent({ setup: () => render }), {
    global: { plugins: [createKeycloak(kc, options)] },
    attachTo: document.body,
  });
  mounted.push(wrapper);
  return wrapper;
}

/** Mounts a component with props in the document (no plugin). */
export function track(wrapper: VueWrapper): VueWrapper {
  mounted.push(wrapper);
  return wrapper;
}

export function cleanup(): void {
  for (const wrapper of mounted.splice(0)) wrapper.unmount();
  document.body.innerHTML = '';
}

/** Types into the field labelled `label` (an `input` event, which the components listen to). */
export function type(label: RegExp | string, value: string): void {
  fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

/** Types into the input named `name`. */
export function typeName(name: string, value: string, scope = 'body'): void {
  const input = document.querySelector<HTMLInputElement>(`${scope} input[name="${name}"]`);
  if (input === null) throw new Error(`no input ${name}`);
  fireEvent.input(input, { target: { value } });
}

/** Submits the challenge form and lets the answer go out. */
export async function submitForm(): Promise<void> {
  await nextTick();
  const form = document.querySelector('form[data-kc-part="form"]');
  if (form === null) throw new Error('no form');
  fireEvent.submit(form);
  await flush();
}

/** Lets pending promises and Vue updates run. */
export async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    await nextTick();
  }
}

/** Renders the signed-in state, like the React tests' `<Status>`. */
export const Status = defineComponent({
  setup() {
    const { isAuthenticated, user } = useKeycloak();
    return () => h('p', { 'data-testid': 'status' }, isAuthenticated.value ? `in:${String(user.value?.preferred_username)}` : 'out');
  },
});
