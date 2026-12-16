import { flushPromises, mount } from '@vue/test-utils';
import { describe, expect, it, vi } from 'vitest';
import { createApp, defineComponent, h, nextTick } from 'vue';
import { defaultLoginStrings, LoginController, type KeycloakWeb } from '@p2-inc/keycloak-web';
import { createKeycloak, provideKeycloak, useKeycloak, type KeycloakState } from '../src';
import { DEMO, IT_PARAMETERS, replay } from '../../keycloak-web/test/support';

/** bob signs in through the recorded username → password exchanges (#1–#4); #6 is the logout. */
const BOB = 'NativeAuthIT.tokensCanBeRefreshedLoggedOutAndRevoked';

async function signIn(kc: KeycloakWeb) {
  const controller = new LoginController(kc, { mode: { kind: 'login', parameters: IT_PARAMETERS } });
  await controller.start();
  const selected = () => {
    const phase = controller.state.phase;
    if (phase.kind !== 'challenges') throw new Error(`no challenges: ${phase.kind}`);
    return phase.selected;
  };
  await controller.submit({ kind: 'username', username: 'bob' }, selected());
  await controller.submit({ kind: 'password', password: 'bob-password' }, selected());
  expect(kc.credentialsManager().snapshot).toBeDefined();
  controller.dispose();
}

/** A component that exposes what `useKeycloak()` returned and renders the signed-in state. */
function probe() {
  const seen: { state?: KeycloakState } = {};
  const Probe = defineComponent({
    setup() {
      const state = useKeycloak();
      seen.state = state;
      return () =>
        h('p', state.restoring.value ? 'restoring' : state.isAuthenticated.value ? `hi ${String(state.user.value?.preferred_username)}` : 'signed out');
    },
  });
  return { Probe, seen };
}

describe('createKeycloak + useKeycloak', () => {
  it('restores with no stored session: not authenticated, nothing sent', async () => {
    const { kc, transport } = replay([BOB], DEMO, { seqs: [] });
    const onRestored = vi.fn();
    const { Probe, seen } = probe();
    const wrapper = mount(Probe, { global: { plugins: [createKeycloak(kc, { onRestored })] } });
    expect(wrapper.text()).toBe('restoring');
    expect(seen.state!.restoring.value).toBe(true);
    await flushPromises();
    expect(wrapper.text()).toBe('signed out');
    expect(seen.state!.restoring.value).toBe(false);
    expect(seen.state!.isAuthenticated.value).toBe(false);
    expect(seen.state!.user.value).toBeUndefined();
    expect(seen.state!.credentials.value).toBeUndefined();
    expect(seen.state!.kc).toBe(kc);
    expect(onRestored).toHaveBeenCalledWith(undefined);
    expect(transport.sent).toHaveLength(0);
    wrapper.unmount();
  });

  it('follows sign-in through LoginController and sign-out', async () => {
    const { kc, transport } = replay([BOB], DEMO, { seqs: [1, 2, 3, 4, 6] });
    const { Probe, seen } = probe();
    const wrapper = mount(Probe, { global: { plugins: [createKeycloak(kc)] } });
    await flushPromises();
    expect(wrapper.text()).toBe('signed out');

    await signIn(kc);
    await nextTick();
    const state = seen.state!;
    expect(state.isAuthenticated.value).toBe(true);
    expect(state.user.value?.preferred_username).toBe('bob');
    expect(state.credentials.value).toBe(kc.credentialsManager().snapshot);
    expect(wrapper.text()).toBe('hi bob');

    await state.signOut();
    await nextTick();
    expect(state.isAuthenticated.value).toBe(false);
    expect(state.user.value).toBeUndefined();
    expect(wrapper.text()).toBe('signed out');
    expect(transport.remaining).toBe(0);
    wrapper.unmount();
  });

  it('skips the restore when told to', async () => {
    const { kc } = replay([BOB], DEMO, { seqs: [] });
    const restore = vi.spyOn(kc, 'restore');
    const { Probe, seen } = probe();
    const wrapper = mount(Probe, { global: { plugins: [createKeycloak(kc, { restore: false })] } });
    expect(seen.state!.restoring.value).toBe(false);
    expect(wrapper.text()).toBe('signed out');
    await flushPromises();
    expect(restore).not.toHaveBeenCalled();
    wrapper.unmount();
  });

  it('stops following the credentials when the app unmounts', async () => {
    const { kc } = replay([BOB], DEMO, { seqs: [1, 2, 3, 4] });
    const { Probe, seen } = probe();
    const app = createApp(Probe).use(createKeycloak(kc));
    app.mount(document.createElement('div'));
    await flushPromises();
    app.unmount();
    await signIn(kc);
    expect(seen.state!.isAuthenticated.value).toBe(false);
  });

  it('throws a clear error without the plugin', () => {
    const { Probe } = probe();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect(() => mount(Probe)).toThrow(/app\.use\(createKeycloak\(kc\)\)/);
    warn.mockRestore();
  });
});

describe('provideKeycloak', () => {
  it('provides the state to a subtree only', async () => {
    const { kc } = replay([BOB], DEMO, { seqs: [] });
    const { Probe, seen } = probe();
    const Parent = defineComponent({
      setup() {
        provideKeycloak(kc);
        return () => h(Probe);
      },
    });
    const wrapper = mount(Parent);
    await flushPromises();
    expect(seen.state!.kc).toBe(kc);
    expect(wrapper.text()).toBe('signed out');
    wrapper.unmount();
  });
});

describe('strings', () => {
  it('gives the default strings with the plugin’s overrides', async () => {
    const { kc } = replay([BOB], DEMO, { seqs: [] });
    const { Probe, seen } = probe();
    const wrapper = mount(Probe, { global: { plugins: [createKeycloak(kc, { strings: { signIn: 'Log in' } })] } });
    await flushPromises();
    expect(seen.state!.strings.signIn).toBe('Log in');
    expect(seen.state!.strings.password).toBe(defaultLoginStrings.password);
    wrapper.unmount();

    const plain = probe();
    mount(plain.Probe, { global: { plugins: [createKeycloak(kc, { restore: false })] } }).unmount();
    expect(plain.seen.state!.strings).toEqual(defaultLoginStrings);
  });
});
