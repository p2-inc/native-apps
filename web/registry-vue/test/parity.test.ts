/**
 * The registry's challenge components render the React registry's markup: the same elements,
 * `data-kc-*` hooks, roles, form attributes and text, so the two registries stay copies of each
 * other. Classes are left out (shadcn-vue's and shadcn/ui's primitives style differently), and so
 * are the primitives' own internals (icons, the checkbox's parts). Every challenge the recorded
 * transcripts contain is rendered by both, idle and submitting.
 */
import { resolve } from 'node:path';
import { mount } from '@vue/test-utils';
import { createElement, type ComponentType } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { h, type Component } from 'vue';
import {
  ChallengeTypes,
  defaultLoginStrings,
  parseChallenge,
  parseFlowContext,
  type Challenge,
  type ChallengeType,
  type FlowContext,
  type JsonValue,
} from '@p2-inc/keycloak-web';
import { challengeComponents } from '@/components/keycloak-challenges';
import { allTranscripts, loadTranscript } from '../../packages/keycloak-web/test/support';

// Loaded by path, so this package's typecheck doesn't compile the React registry (its `@/` is another root).
const reactChallengesPath = resolve(import.meta.dirname, '../../registry/src/components/keycloak-challenges.tsx');
const reactRegistry = (await import(/* @vite-ignore */ reactChallengesPath)) as { challengeComponents: Record<string, ComponentType<object>> };

/** Attributes that carry structure or behavior; ids (and what points at them) differ by design. */
const COMPARED = /^(data-kc-.*|data-invalid|role|type|name|autocomplete|inputmode|maxlength|disabled|required|multiple|hidden|readonly|novalidate|href|target|rel|aria-(?!describedby|hidden).*)$/;

interface Shape {
  tag: string;
  attrs: Record<string, string>;
  text: string;
  children: Shape[];
}

function shape(el: Element): Shape {
  const tag = el.tagName.toLowerCase();
  // An icon is an icon; a checkbox is the primitive's own markup (a button in reka-ui, a span in Base UI).
  if (tag === 'svg') return { tag, attrs: {}, text: '', children: [] };
  if (el.getAttribute('data-slot') === 'checkbox') return { tag: 'checkbox', attrs: {}, text: '', children: [] };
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
  // Base UI's checkbox renders a hidden input of its own next to the box.
  const children = [...el.children].filter((c) => !(c.tagName === 'INPUT' && c.previousElementSibling?.getAttribute('data-slot') === 'checkbox'));
  return { tag, attrs, text, children: children.map(shape) };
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
    { type: 'update_password', id: 'update-1', params: { hints: ['At least 8 characters'], logout_other_sessions: true } },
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
  const component = reactRegistry.challengeComponents[sample.challenge.type]!;
  const container = document.createElement('div');
  container.innerHTML = renderToStaticMarkup(createElement(component, props(sample, isSubmitting)));
  return shapes(container);
}

function renderVue(sample: Sample, isSubmitting: boolean): Shape[] {
  const component = challengeComponents[sample.challenge.type] as Component;
  const wrapper = mount({ render: () => h(component, props(sample, isSubmitting)) });
  const container = document.createElement('div');
  container.innerHTML = wrapper.html();
  wrapper.unmount();
  return shapes(container);
}

describe('challenge markup parity with the shadcn/ui (React) registry', () => {
  beforeAll(() => {
    // A countdown reads the clock in both renders.
    vi.useFakeTimers({ toFake: ['Date'], now: 1_700_000_000_000 });
    return () => vi.useRealTimers();
  });

  it('covers every challenge type', () => {
    const covered = new Set(samples.map((s) => s.challenge.type));
    expect([...ChallengeTypes, 'unknown'].filter((t) => !covered.has(t as ChallengeType))).toEqual([]);
  });

  it.each(samples.flatMap((s) => [[`${s.name}`, s, false] as const, [`${s.name} (submitting)`, s, true] as const]))('%s', (_name, sample, isSubmitting) => {
    const vue = renderVue(sample, isSubmitting);
    expect(vue.length).toBeGreaterThan(0);
    expect(vue).toEqual(renderReact(sample, isSubmitting));
  });
});
