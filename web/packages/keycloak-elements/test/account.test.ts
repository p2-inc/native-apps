import { findByLabelText, findByText, fireEvent, getByLabelText, waitFor } from '@testing-library/dom';
import { afterEach, describe, expect, it } from 'vitest';
import { DEMO, replay } from '../../keycloak-web/test/support';
import type { KcCredentials, KcSessions } from '../src';
import { button, mount, signInAda, type, useInstance } from './helpers';

afterEach(() => {
  document.body.innerHTML = '';
});

describe('<kc-profile>', () => {
  it('renders nothing signed out, then the profile, the refused field, and saves', async () => {
    const { kc, transport } = replay(['AccountIT.adaReadsHerProfileAndSavesIt'], DEMO);
    useInstance(kc);
    const el = mount('<kc-profile></kc-profile>');
    const saved: unknown[] = [];
    el.addEventListener('kc-saved', (e) => saved.push((e as CustomEvent).detail));
    await (el as unknown as { updateComplete: Promise<boolean> }).updateComplete;
    expect(el.querySelector('[data-kc-widget]')).toBeNull();

    await signInAda(kc);
    // `${firstName}` labels resolve through the strings.
    expect(((await findByLabelText(el, 'Email')) as HTMLInputElement).value).toBe('ada@example.com');
    expect((getByLabelText(el, 'Username') as HTMLInputElement).disabled).toBe(true);
    expect(getByLabelText(el, 'First name').getAttribute('autocomplete')).toBe('given-name');

    type('email', 'not-an-email', el);
    fireEvent.click(button('Save', el));
    await findByText(el, 'Invalid email address.');

    type('email', 'ada@example.com', el);
    type('firstName', 'Adeline', el);
    fireEvent.click(button('Save', el));
    await findByText(el, 'Saved.');
    expect((getByLabelText(el, 'First name') as HTMLInputElement).value).toBe('Adeline');
    expect(saved.length).toBe(1);
    expect(transport.remaining).toBe(0);
  });
});

describe('<kc-credentials>', () => {
  it('lists the credential types, renames and removes the authenticator app', async () => {
    const { kc, transport } = replay(['AccountIT.adaRenamesAndRemovesHerAuthenticatorApp'], DEMO);
    useInstance(kc);
    await signInAda(kc);
    const el = mount<KcCredentials>('<kc-credentials hidden-types="recovery-authn-codes"></kc-credentials>');
    // The recording's sign-in is older than any limit: skip the confirm-it's-you step here.
    el.maxAuthAge = Number.POSITIVE_INFINITY;
    const changed: unknown[] = [];
    el.addEventListener('kc-changed', () => changed.push(undefined));
    const otp = await waitFor(() => {
      const found = el.querySelector<HTMLElement>('[data-kc-credential-type="otp"]');
      if (found === null) throw new Error('no otp type');
      return found;
    });
    expect(otp.querySelector('h3')?.textContent).toBe('Authenticator application');
    const password = el.querySelector<HTMLElement>('[data-kc-credential-type="password"]')!;
    expect(button('Change', password)).toBeTruthy();
    expect(() => button('Remove', password)).toThrow();
    expect(el.querySelector('[data-kc-credential-type="recovery-authn-codes"]')).toBeNull();

    fireEvent.click(button('Rename', otp));
    await waitFor(() => expect(otp.querySelector('input[name="label"]')).not.toBeNull());
    type('label', 'Work phone', otp);
    fireEvent.click(button('Save', otp));
    await waitFor(() => expect(otp.textContent).toContain('Work phone'));

    fireEvent.click(button('Remove', otp));
    await findByText(otp, 'Remove Work phone?');
    fireEvent.click(button('Remove', otp.querySelector('[data-kc-part="confirm"]')!));
    await waitFor(() => expect(transport.remaining).toBe(0));
    await waitFor(() => expect(otp.textContent).not.toContain('Work phone'));
    // No authenticator app left: "Add" runs CONFIGURE_TOTP.
    expect(button('Add', otp).getAttribute('data-kc-action')).toBe('CONFIGURE_TOTP');
    expect(changed.length).toBe(2);
  });

  it('asks the user to confirm it is them before removing after a while', async () => {
    const { kc } = replay(['AccountIT.adaRenamesAndRemovesHerAuthenticatorApp'], DEMO, { range: [1, 6] });
    useInstance(kc);
    await signInAda(kc);
    const el = mount<KcCredentials>('<kc-credentials max-auth-age="0"></kc-credentials>');
    const find = (root: ParentNode, selector: string) =>
      waitFor(() => {
        const found = root.querySelector<HTMLElement>(selector);
        if (found === null) throw new Error(`no ${selector}`);
        return found;
      });
    const otp = await find(el, '[data-kc-credential-type="otp"]');
    fireEvent.click(button('Remove', otp));
    fireEvent.click(button('Remove', await find(otp, '[data-kc-part="confirm"]')));
    // The step-up replaces the list; it starts its own flow (not recorded here).
    await waitFor(() => expect(el.querySelector('kc-step-up')).not.toBeNull());
    expect(el.querySelector('kc-step-up')?.getAttribute('max-age')).toBe('0');
  });
});

describe('<kc-sessions>', () => {
  it('lists the sessions, signs out one, then every other one', async () => {
    const { kc, transport, transcripts } = replay(['AccountIT.adaSeesHerDevicesAndSignsOutTheOtherSession'], DEMO, { range: [11, 20] });
    const recordedDelete = transcripts[0]!.exchanges.find((e) => e.request.method === 'DELETE')!.request.path;
    const signedOut = recordedDelete.slice(recordedDelete.lastIndexOf('/') + 1);
    useInstance(kc);
    await signInAda(kc);
    const el = mount<KcSessions>('<kc-sessions theme="dark"></kc-sessions>');
    await waitFor(() => expect(el.querySelectorAll('[data-kc-session]').length).toBe(3));
    expect(el.querySelector('[data-kc-root]')?.getAttribute('data-kc-theme')).toBe('dark');
    expect(el.querySelector('[data-kc-current] [data-kc-part="badge"]')?.textContent).toBe('This device');
    expect([...el.querySelectorAll('button')].filter((b) => b.textContent?.trim() === 'Sign out').length).toBe(2);

    fireEvent.click(button('Sign out', el.querySelector<HTMLElement>(`[data-kc-session="${signedOut}"]`)!));
    await waitFor(() => expect(el.querySelectorAll('[data-kc-session]').length).toBe(2));

    fireEvent.click(button('Sign out everywhere else', el));
    await waitFor(() => expect(el.querySelectorAll('[data-kc-session]').length).toBe(1));
    expect(() => button('Sign out everywhere else', el)).toThrow();
    expect(transport.remaining).toBe(0);
  });
});
