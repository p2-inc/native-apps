/**
 * The Vue components render the React components' markup: the same elements, `data-kc-*` hooks,
 * roles, form attributes and text, so `@p2-inc/keycloak-elements/theme.css` (and any stylesheet
 * written for the React components) styles both. Every challenge the recorded transcripts contain
 * is rendered by both, idle and submitting, then the whole sign-in and registration views.
 */
import { mount } from '@vue/test-utils';
import { createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { h, type Component } from 'vue';
import {
  defaultLoginStrings,
  KeycloakWeb,
  MemoryStore,
  parseChallenge,
  parseFlowContext,
  ChallengeTypes,
  type Challenge,
  type ChallengeType,
  type FlowContext,
  type JsonValue,
} from '@p2-inc/keycloak-web';
import * as react from '@p2-inc/keycloak-web-react';
import { defaultChallengeComponents, SignIn } from '../src';
import { DEMO, IT_PARAMETERS, MockTransport, allTranscripts, exchange, loadTranscript } from '../../keycloak-web/test/support';
import { cleanup, renderWith } from './support';

/** Attributes that carry structure or behavior; ids (and what points at them) differ by design. */
const COMPARED = /^(data-.*|role|type|name|autocomplete|inputmode|maxlength|disabled|required|multiple|hidden|readonly|novalidate|href|target|rel|aria-(?!describedby).*)$/;

interface Shape {
  tag: string;
  attrs: Record<string, string>;
  text: string;
  children: Shape[];
}

function shape(el: Element): Shape {
  const attrs: Record<string, string> = {};
  for (const a of [...el.attributes].sort((x, y) => x.name.localeCompare(y.name))) {
    if (COMPARED.test(a.name)) attrs[a.name] = a.value;
    if (a.name === 'aria-describedby') attrs[a.name] = '(id)';
    // A radio group's name is generated like an id.
    if (a.name === 'name' && el.getAttribute('type') === 'radio') attrs[a.name] = '(id)';
  }
  const text = [...el.childNodes]
    .filter((n) => n.nodeType === Node.TEXT_NODE)
    .map((n) => n.textContent)
    .join('')
    .replace(/\s+/g, ' ')
    .trim();
  return { tag: el.tagName.toLowerCase(), attrs, text, children: [...el.children].map(shape) };
}

function shapes(container: Element): Shape[] {
  return [...container.children].map(shape);
}

interface Sample {
  name: string;
  challenge: Challenge;
  challenges: Challenge[];
  context: FlowContext;
}

/** Every distinct challenge of every recorded response, with its set and context. */
function recordedSamples(): Sample[] {
  const seen = new Set<string>();
  const samples: Sample[] = [];
  for (const name of allTranscripts()) {
    for (const e of loadTranscript(name).exchanges) {
      const json = e.response.json as { challenges?: JsonValue[]; context?: JsonValue } | undefined;
      if (!Array.isArray(json?.challenges)) continue;
      const challenges = json.challenges.map(parseChallenge).filter((c): c is Challenge => c !== undefined);
      const context = parseFlowContext(json.context);
      for (const challenge of challenges) {
        const key = JSON.stringify([challenge.raw, challenges.map((c) => c.type), context.username ?? null]);
        if (seen.has(key)) continue;
        seen.add(key);
        samples.push({ name: `${name} ${challenge.wireType}`, challenge, challenges, context });
      }
    }
  }
  return samples;
}

/** Types the transcripts don't hold (or not in every variant). */
function syntheticSamples(): Sample[] {
  const context: FlowContext = { stepUp: false, raw: {} };
  const raw: JsonValue[] = [
    { type: 'select', id: 'select-1', params: { options: [] } },
    { type: 'something_new', id: 'new-1', skippable: true },
    { type: 'captcha', id: 'captcha-1', params: { vendor: 'turnstile', site_key: 'k' } },
    { type: 'push_enrollment', id: 'push-enroll-1', skippable: true },
    { type: 'otp', id: 'otp-sms', params: { channel: 'sms', digits: 6, sent: false } },
    { type: 'verify_email', id: 'verify-1', skippable: true, params: { digits: 6, sent: false } },
    { type: 'pin', id: 'pin-1', label: 'Your PIN', params: { length: 4 }, error: { code: 'invalid_pin' } },
  ];
  return raw.map((json) => {
    const challenge = parseChallenge(json)!;
    return { name: `synthetic ${challenge.wireType}`, challenge, challenges: [challenge], context };
  });
}

const samples = [...recordedSamples(), ...syntheticSamples()];

function props(sample: Sample, isSubmitting: boolean) {
  return {
    challenge: sample.challenge,
    challenges: sample.challenges,
    context: sample.context,
    controller: undefined as never,
    strings: defaultLoginStrings,
    isSubmitting,
    verifying: false,
    submit: () => Promise.resolve(),
  };
}

function renderReact(sample: Sample, isSubmitting: boolean): Shape[] {
  const component = react.defaultChallengeComponents[sample.challenge.type] as unknown as (p: object) => null;
  const container = document.createElement('div');
  container.innerHTML = renderToStaticMarkup(createElement(component, props(sample, isSubmitting)));
  return shapes(container);
}

function renderVue(sample: Sample, isSubmitting: boolean): Shape[] {
  const component = defaultChallengeComponents[sample.challenge.type] as Component;
  const wrapper = mount({ render: () => h(component, props(sample, isSubmitting)) });
  const container = document.createElement('div');
  container.innerHTML = wrapper.html();
  wrapper.unmount();
  return shapes(container);
}

describe('challenge markup parity with @p2-inc/keycloak-web-react', () => {
  beforeAll(() => {
    // A countdown reads the clock in both renders.
    vi.useFakeTimers({ toFake: ['Date'], now: 1_700_000_000_000 });
    return () => vi.useRealTimers();
  });

  it('covers every challenge type', () => {
    const covered = new Set(samples.map((s) => s.challenge.type));
    expect([...ChallengeTypes, 'unknown'].filter((t) => !covered.has(t as ChallengeType))).toEqual([]);
  });

  it.each(samples.flatMap((s) => [[`${s.name}`, s, false] as const, [`${s.name} (submitting)`, s, true] as const]))(
    '%s',
    (_name, sample, isSubmitting) => {
      const vue = renderVue(sample, isSubmitting);
      expect(vue.length).toBeGreaterThan(0);
      expect(vue).toEqual(renderReact(sample, isSubmitting));
    }
  );
});

describe('view markup parity with @p2-inc/keycloak-web-react', () => {
  let root: Root | undefined;
  afterEach(() => {
    root?.unmount();
    root = undefined;
    cleanup();
  });

  /** A realm that offers registration and reset, the login's username step, then the registration form. */
  function harness(): KeycloakWeb {
    const metadata = exchange(loadTranscript('RegistrationIT.metadataAdvertisesRegistrationAndReset'), 1);
    const login = exchange(loadTranscript('NativeAuthIT.happyPathUsernamePasswordTotpYieldsTokensWithoutRedirectUri'), 1);
    const registration = exchange(loadTranscript('RegistrationIT.fieldErrorsComeBackOnTheRegistrationChallenge'), 1);
    return KeycloakWeb.configure({
      issuer: 'http://localhost:1/realms/demo',
      clientId: DEMO,
      transport: new MockTransport([metadata, login, registration]),
      storage: new MemoryStore(),
      onWarning: () => {},
    });
  }

  async function until(container: Element, selector: string): Promise<void> {
    await vi.waitFor(() => {
      if (container.querySelector(selector) === null) throw new Error(`no ${selector}`);
    });
  }

  it('renders the same sign-in view, links included, and the same registration view after "Create an account"', async () => {
    const reactContainer = document.createElement('div');
    document.body.append(reactContainer);
    root = createRoot(reactContainer);
    root.render(createElement(react.KeycloakProvider, { kc: harness(), children: createElement(react.SignIn, { parameters: IT_PARAMETERS }) }));

    renderWith(harness(), () => h(SignIn, { parameters: IT_PARAMETERS }));
    const vueContainer = document.querySelector('[data-v-app]')!;

    for (const container of [reactContainer, vueContainer]) await until(container, '[data-kc-link="sign-up"]');
    expect(shapes(vueContainer)).toEqual(shapes(reactContainer));

    for (const container of [reactContainer, vueContainer]) {
      container.querySelector<HTMLButtonElement>('[data-kc-link="sign-up"]')!.click();
    }
    for (const container of [reactContainer, vueContainer]) await until(container, 'form[data-kc-challenge="registration"]');
    expect(shapes(vueContainer)).toEqual(shapes(reactContainer));
  });
});
