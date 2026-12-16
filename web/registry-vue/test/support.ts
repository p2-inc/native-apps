import { fireEvent, screen } from '@testing-library/dom';
import { mount, type VueWrapper } from '@vue/test-utils';
import { defineComponent, h, nextTick, type VNodeChild } from 'vue';
import type { KeycloakWeb } from '@p2-inc/keycloak-web';
import { createKeycloak, useKeycloak, type KeycloakVueOptions } from '@p2-inc/keycloak-web-vue-components';

const mounted: VueWrapper[] = [];

/** Mounts `render` in the document under `createKeycloak(kc)`, like `<KeycloakProvider kc={kc}>` in the React registry's tests. */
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

/**
 * Types into the field labelled `label` (an `input` event, which `v-model` listens to). shadcn-vue's
 * `<Input>` passes the value up from a watcher, so it reaches the component on the next tick.
 */
export async function type(label: RegExp | string, value: string): Promise<void> {
  fireEvent.input(screen.getByLabelText(label), { target: { value } });
  await nextTick();
}

/** Submits the first form and lets the answer go out. */
export async function submit(): Promise<void> {
  await nextTick();
  const form = document.querySelector('form');
  if (form === null) throw new Error('no form');
  fireEvent.submit(form);
  await flush();
}

/** Clicks and lets the outcome render. */
export async function click(element: HTMLElement): Promise<void> {
  fireEvent.click(element);
  await flush();
}

/** Lets pending promises and Vue updates run. */
export async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    await nextTick();
  }
}

/** Renders the signed-in state, like the React registry tests' `<Status>`. */
export const Status = defineComponent({
  setup() {
    const { isAuthenticated, user } = useKeycloak();
    return () => h('p', { 'data-testid': 'status' }, isAuthenticated.value ? `in:${String(user.value?.preferred_username)}` : 'out');
  },
});
