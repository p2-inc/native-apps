import { waitFor } from '@testing-library/dom';
import { afterEach, describe, expect, it } from 'vitest';
import { KeycloakWeb, MemoryStore } from '@p2-inc/keycloak-web';
import { DEMO, MockTransport, replay } from '../../keycloak-web/test/support';
import { configure, elementsState, keycloak, showStepUpDialog, themeCss } from '../src';
import { mount, signInAda } from './helpers';

afterEach(() => {
  document.body.innerHTML = '';
});

describe('configure', () => {
  it('restores the session, shows <kc-signed-out> then <kc-signed-in>, and adds the theme once', async () => {
    const pending = keycloak();
    const { kc } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO, { range: [1, 5] });
    const signedIn = mount('<kc-signed-in><p>Hello</p></kc-signed-in>');
    const signedOut = mount('<kc-signed-out><p>Please sign in</p></kc-signed-out>');
    // Nothing configured yet: both stay hidden.
    await waitFor(() => expect(signedIn.hidden && signedOut.hidden).toBe(true));
    const restored = new Promise((resolve) => document.addEventListener('kc-restored', resolve, { once: true }));

    expect(configure(kc, { stepUpDialog: false, strings: { signIn: 'Log in' } })).toBe(kc);
    expect(await pending).toBe(kc);
    expect(elementsState()?.strings.signIn).toBe('Log in');
    await restored;
    expect(elementsState()?.restoring).toBe(false);
    await waitFor(() => expect(signedOut.hidden).toBe(false));
    expect(signedIn.hidden).toBe(true);
    // The children are the page's own, left as they are.
    expect(signedOut.innerHTML).toBe('<p>Please sign in</p>');

    await signInAda(kc);
    await waitFor(() => expect(signedIn.hidden).toBe(false));
    expect(signedOut.hidden).toBe(true);

    configure(kc, { stepUpDialog: false, restore: false });
    const sheets = [...(document.adoptedStyleSheets ?? [])].filter((s) => [...s.cssRules].some((r) => r.cssText.includes('keycloak-elements')));
    const styles = document.querySelectorAll('style[data-kc-elements]');
    expect(sheets.length + styles.length).toBe(1);
  });

  it('accepts options instead of an instance', () => {
    const kc = configure(
      { issuer: 'https://auth.example.com/realms/acme/', clientId: 'web', storage: 'memory', transport: new MockTransport([]) },
      { restore: false, injectStyles: false, stepUpDialog: false }
    );
    expect(kc.issuer).toBe('https://auth.example.com/realms/acme');
    expect(elementsState()?.restoring).toBe(false);
  });

  it('keeps every theme rule out of the way of the page: no specificity, in a layer', () => {
    expect(themeCss.trim().startsWith('@layer keycloak-elements')).toBe(true);
    const selectors = [...themeCss.matchAll(/^\s*([^\s@{}][^{}\n]*)\{/gm)].map((m) => m[1]!.trim());
    expect(selectors.length).toBeGreaterThan(20);
    for (const selector of selectors) expect(selector, selector).toMatch(/^:where\(/);
  });
});

describe('step-up dialog', () => {
  it('shows <kc-step-up> for the requested level and resolves false when dismissed', async () => {
    const kc = KeycloakWeb.configure({
      issuer: 'http://localhost:1/realms/demo',
      clientId: DEMO,
      transport: new MockTransport([]),
      storage: new MemoryStore(),
      onWarning: () => {},
    });
    const outcome = showStepUpDialog(kc, { acrValues: '2' });
    const dialog = document.querySelector('dialog[data-kc-part="step-up-dialog"]')!;
    expect(dialog.querySelector('kc-step-up')?.getAttribute('acr-values')).toBe('2');
    dialog.dispatchEvent(new Event('cancel'));
    expect(await outcome).toBe(false);
    expect(document.querySelector('dialog')).toBeNull();
  });
});
