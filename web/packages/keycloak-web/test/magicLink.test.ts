/** The emailed sign-in link (spec/03 §4.21), replayed from MagicLinkIT. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LoginController, accessTokenClaims, answerFields, parseMetadata, type LoginParameters, type LoginResult } from '../src';
import { authorized, exchange, loadTranscript, replay, requireChallenge } from './support';

const CLIENT = 'demo-native-magic-link';
const METADATA = 'MagicLinkIT.metadataAdvertisesMagicLink';
const PARAMETERS: LoginParameters = { scope: 'openid profile', deviceName: 'NativeAuthIT' };

function harness(name: string) {
  return replay([`MagicLinkIT.${name}`], CLIENT, { metadataFrom: METADATA });
}

/** Bob's username; the server then offers his password or a link. */
async function identify(kc: ReturnType<typeof replay>['kc']) {
  const flow = await kc.authentication().startLogin(PARAMETERS);
  const step = await flow.respond({ kind: 'username', username: 'bob' }, requireChallenge(await flow.start(), 'username'));
  return { flow, link: requireChallenge(step, 'magic_link') };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('magic_link', () => {
  it('metadata advertises the type', () => {
    expect(parseMetadata(exchange(loadTranscript(METADATA), 1).response.json).challengeTypesSupported).toContain('magic_link');
  });

  it('encodes send as action=resend and poll as action=poll', () => {
    expect(answerFields({ kind: 'magicLinkSend' })).toEqual([['action', 'resend']]);
    expect(answerFields({ kind: 'magicLinkPoll' })).toEqual([['action', 'poll']]);
  });

  it('bob sends a link, polls while it is unopened, and is signed in once it is opened', async () => {
    const { kc, transport } = harness('bobSignsInWithTheEmailedLink');
    const { flow, link } = await identify(kc);
    expect(link.label).toBe('Email me a sign-in link');
    expect(link.params).toMatchObject({ sent: false, isPending: false, emailMasked: 'b***@example.com', pollInterval: 2 });

    let step = await flow.respond({ kind: 'magicLinkSend' }, link);
    const sent = requireChallenge(step, 'magic_link');
    expect(sent.params).toMatchObject({ sent: true, status: 'pending', isPending: true });
    expect(sent.params.expiresAt).toBe(1796274912 * 1000);
    expect(sent.params.resendAllowedAt).toBe(1796274317 * 1000);

    step = await flow.respond({ kind: 'magicLinkPoll' }, sent);
    const waiting = requireChallenge(step, 'magic_link');
    expect(waiting.error).toBeUndefined();
    expect(waiting.params.isPending).toBe(true);

    step = await flow.respond({ kind: 'magicLinkPoll' }, waiting);
    expect(accessTokenClaims(authorized(step).credentials)?.preferred_username).toBe('bob');
    expect(transport.remaining).toBe(0);
  });

  it('the controller polls the link by itself until it is opened', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const { kc, transport } = harness('bobSignsInWithTheEmailedLink');
    const results: LoginResult[] = [];
    const controller = new LoginController(kc, { mode: { kind: 'login', parameters: PARAMETERS }, onResult: (r) => results.push(r) });
    const phase = () => {
      const p = controller.state.phase;
      if (p.kind !== 'challenges') throw new Error(`no challenges: ${p.kind}`);
      return p;
    };
    await controller.start();
    await controller.submit({ kind: 'username', username: 'bob' }, phase().selected);
    expect(phase().selected.type).toBe('password');
    const link = phase().challenges.find((c) => c.type === 'magic_link')!;
    controller.select(link);
    await controller.submit({ kind: 'magicLinkSend' }, link);
    expect(phase().selected.type).toBe('magic_link');

    // Two polls, poll_interval (2 s) apart: the first finds the link unopened, the second signs in.
    for (let i = 0; i < 2 && results.length === 0; i++) {
      await vi.advanceTimersByTimeAsync(2000);
      // The poll signs a DPoP proof (real WebCrypto work): let it settle by the wall clock.
      const remaining = transport.remaining;
      const deadline = Date.now() + 5000;
      while (transport.remaining === remaining && Date.now() < deadline) await new Promise((r) => setImmediate(r));
    }
    const deadline = Date.now() + 5000;
    while (results.length === 0 && Date.now() < deadline) await new Promise((r) => setImmediate(r));
    expect(results.map((r) => r.kind)).toEqual(['authorized']);
    expect(transport.sent.filter((r) => r.body?.includes('action=poll'))).toHaveLength(2);
    expect(transport.remaining).toBe(0);
    // Up to three wall-clock waits for real WebCrypto (5 s each) do not fit vitest's default 5 s on a slow CI runner.
  }, 20_000);

  it('a poll before any link was sent is expired and does not poll on', async () => {
    const { kc, transport } = harness('pollingBeforeALinkWasSentIsExpired');
    const { flow, link } = await identify(kc);
    const next = requireChallenge(await flow.respond({ kind: 'magicLinkPoll' }, link), 'magic_link');
    expect(next.error).toEqual({ code: 'expired', message: 'No sign-in link is pending; request a new one' });
    expect(next.params).toMatchObject({ sent: false, isPending: false });
    expect(transport.remaining).toBe(0);
  });

  it('another link waits for resend_allowed_at', async () => {
    const { kc, transport } = harness('anotherLinkWaitsForTheCooldown');
    const { flow, link } = await identify(kc);
    const sent = requireChallenge(await flow.respond({ kind: 'magicLinkSend' }, link), 'magic_link');
    const again = requireChallenge(await flow.respond({ kind: 'magicLinkSend' }, sent), 'magic_link');
    expect(again.error?.code).toBe('resend_too_soon');
    // Still waiting on the first link.
    expect(again.params.isPending).toBe(true);
    expect(transport.remaining).toBe(0);
  });

});
