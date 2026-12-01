import { fireEvent } from '@testing-library/dom';
import { LoginController, type KeycloakWeb } from '@p2-inc/keycloak-web';
import { IT_PARAMETERS } from '../../keycloak-web/test/support';
import { configure } from '../src';

/** Configures the elements with a replaying instance, without the dialog or the restore. */
export function useInstance(kc: KeycloakWeb): KeycloakWeb {
  return configure(kc, { stepUpDialog: false });
}

/** Adds markup to the page and returns its first element. */
export function mount<T extends HTMLElement = HTMLElement>(markup: string): T {
  const host = document.createElement('div');
  host.innerHTML = markup;
  document.body.append(host);
  return host.firstElementChild as T;
}

export function input(name: string, root: ParentNode = document): HTMLInputElement {
  const el = root.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  if (el === null) throw new Error(`no input ${name}`);
  return el;
}

export function type(name: string, value: string, root: ParentNode = document): void {
  const el = input(name, root);
  el.value = value;
  fireEvent.input(el);
}

export function submitForm(root: ParentNode = document): void {
  const form = root.querySelector('form[data-kc-part="form"]');
  if (form === null) throw new Error('no form');
  fireEvent.submit(form);
}

export function button(name: string, root: ParentNode = document): HTMLButtonElement {
  const found = [...root.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent?.trim() === name);
  if (found === undefined) throw new Error(`no button ${name}`);
  return found;
}

/** ada signs in through the recorded username → password → TOTP exchanges (AccountIT). */
export async function signInAda(kc: KeycloakWeb): Promise<void> {
  const controller = new LoginController(kc, { mode: { kind: 'login', parameters: IT_PARAMETERS } });
  await controller.start();
  const selected = () => {
    const phase = controller.state.phase;
    if (phase.kind !== 'challenges') throw new Error(`no challenges: ${phase.kind}`);
    return phase.selected;
  };
  await controller.submit({ kind: 'username', username: 'ada' }, selected());
  await controller.submit({ kind: 'password', password: 'alice-password' }, selected());
  await controller.submit({ kind: 'totp', code: '000000' }, selected());
  controller.dispose();
}
