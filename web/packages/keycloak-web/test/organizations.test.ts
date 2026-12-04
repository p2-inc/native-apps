/** Organization selection (spec/03 §4.20), replayed from OrganizationIT. */
import { describe, expect, it } from 'vitest';
import { LoginController, NativeAuthError, accessTokenClaims, decodeForm, parseMetadata, type HttpRequest, type LoginParameters, type LoginResult } from '../src';
import { authorized, exchange, loadTranscript, replay, requireChallenge } from './support';

const ORG_CLIENT = 'demo-native-org';
const PARAMETERS: LoginParameters = { scope: 'openid profile', deviceName: 'OrganizationIT' };

/** Username and password as the IT answers them, then the step after. */
async function signIn(kc: ReturnType<typeof replay>['kc'], username: string, parameters: LoginParameters) {
  const flow = await kc.authentication().startLogin({ ...PARAMETERS, ...parameters });
  let step = await flow.start();
  step = await flow.respond({ kind: 'username', username }, requireChallenge(step, 'username'));
  step = await flow.respond({ kind: 'password', password: 'org-password' }, requireChallenge(step, 'password'));
  return { flow, step };
}

describe('organization_select', () => {
  it('metadata advertises the type', () => {
    const t = loadTranscript('OrganizationIT.metadataAdvertisesOrganizationSelect');
    expect(parseMetadata(exchange(t, 1).response.json).challengeTypesSupported).toContain('organization_select');
  });

  it('olga picks one of her organizations after two refused answers', async () => {
    const { kc, transport, transcripts } = replay(['OrganizationIT.olgaPicksAnOrganization'], ORG_CLIENT);
    const { flow, step } = await signIn(kc, 'olga', { prompt: 'select_account' });
    const select = requireChallenge(step, 'organization_select');
    expect(select.required).toBe(true);
    expect(select.params.organizations.map((o) => o.displayName).sort()).toEqual(['Acme Inc.', 'Globex Corporation']);
    expect(select.params.organizations.map((o) => o.name).sort()).toEqual(['acme', 'globex']);
    const globex = select.params.organizations.find((o) => o.name === 'globex')!;

    let next = await flow.respond({ kind: 'organizationSelect', organizationId: '' }, select);
    expect(requireChallenge(next, 'organization_select').error?.code).toBe('missing_credential');
    next = await flow.respond({ kind: 'organizationSelect', organizationId: 'not-an-organization' }, requireChallenge(next, 'organization_select'));
    expect(requireChallenge(next, 'organization_select').error?.code).toBe('invalid_organization');
    next = await flow.respond({ kind: 'organizationSelect', organizationId: globex.id }, requireChallenge(next, 'organization_select'));
    const credentials = authorized(next).credentials;
    expect((accessTokenClaims(credentials)?.active_organization as { name?: string }).name).toBe('globex');
    expect(transcripts[0]!.exchanges.some((e) => e.request.form?.organization_id === globex.id)).toBe(true);
    expect(transport.remaining).toBe(0);
  });

  it('account_hint picks the organization without a challenge', async () => {
    const { kc, transport, transcripts } = replay(['OrganizationIT.olgaSignsInToTheHintedOrganizationWithoutBeingAsked'], ORG_CLIENT);
    const hint = transcripts[0]!.exchanges[0]!.request.form?.account_hint as string;
    expect(hint).toBeTruthy();
    const { flow, step } = await signIn(kc, 'olga', { accountHint: hint });
    const credentials = authorized(step).credentials;
    expect((accessTokenClaims(credentials)?.active_organization as { name?: string }).name).toBe('acme');
    expect(transport.remaining).toBe(0);
  });

  it('a user without an organization is refused with a reason', async () => {
    const { kc, transport } = replay(['OrganizationIT.ottoHasNoOrganization'], ORG_CLIENT);
    await expect(signIn(kc, 'otto', { prompt: 'select_account' })).rejects.toSatisfy(
      (e: unknown) => e instanceof NativeAuthError && e.code === 'access_denied' && e.errorDescription === 'The user is not a member of any organization'
    );
    expect(transport.remaining).toBe(0);
  });

  it('the controller selects the active organization first', async () => {
    const { kc } = replay(['OrganizationIT.olgaPicksAnOrganization'], ORG_CLIENT, { range: [1, 3] });
    const controller = new LoginController(kc, { mode: { kind: 'login', parameters: { ...PARAMETERS, prompt: 'select_account' } } });
    await controller.start();
    const pick = (type: string) => {
      const phase = controller.state.phase;
      if (phase.kind !== 'challenges' || phase.selected.type !== type) throw new Error(`expected ${type}, got ${JSON.stringify(phase.kind)}`);
      return phase.selected;
    };
    await controller.submit({ kind: 'username', username: 'olga' }, pick('username'));
    await controller.submit({ kind: 'password', password: 'org-password' }, pick('password'));
    expect(pick('organization_select').type).toBe('organization_select');
    controller.dispose();
  });

  it('the controller shows a refused login as failed and starts over on restart()', async () => {
    // The recorded refusal twice: the first attempt, then the one restart() starts.
    const { kc, transport } = replay(['OrganizationIT.ottoHasNoOrganization', 'OrganizationIT.ottoHasNoOrganization'], ORG_CLIENT);
    const results: LoginResult[] = [];
    const controller = new LoginController(kc, {
      mode: { kind: 'login', parameters: { ...PARAMETERS, prompt: 'select_account' } },
      onResult: (r) => results.push(r),
    });
    const attempt = async () => {
      const selected = () => {
        const phase = controller.state.phase;
        if (phase.kind !== 'challenges') throw new Error(`expected challenges, got ${phase.kind}`);
        return phase.selected;
      };
      await controller.submit({ kind: 'username', username: 'otto' }, selected());
      await controller.submit({ kind: 'password', password: 'org-password' }, selected());
    };
    await controller.start();
    await attempt();
    const phase = controller.state.phase;
    expect(phase.kind === 'finished' && phase.result.kind === 'failed' && phase.result.error.errorDescription).toBe(
      'The user is not a member of any organization'
    );

    await controller.restart();
    expect(controller.state.phase.kind).toBe('challenges');
    await attempt();
    expect(results.map((r) => r.kind)).toEqual(['failed', 'failed']);
    expect(transport.remaining).toBe(0);
  });

  it('switching revokes the token set the switch endpoint returns and keeps the client’s own', async () => {
    const t = loadTranscript('OrganizationIT.olgaSwitchesHerActiveOrganization');
    const revoked: HttpRequest[] = [];
    const switches: string[] = [];
    const { kc, transport } = replay(['OrganizationIT.olgaSwitchesHerActiveOrganization'], ORG_CLIENT, {
      intercept: (r) => {
        if (r.url.includes('/users/switch-organization')) switches.push(r.url);
        if (!r.url.endsWith('/protocol/openid-connect/revoke')) return undefined;
        revoked.push(r);
        return { status: 200, headers: {}, body: '' };
      },
    });
    const hint = t.exchanges[0]!.request.form?.account_hint as string;
    const { step } = await signIn(kc, 'olga', { accountHint: hint });
    await kc.credentialsManager().store(authorized(step).credentials);
    const organizations = kc.organizations();
    await organizations.mine();
    await organizations.activeId();
    const globex = (exchange(t, 7).request.json as { id: string }).id;
    await organizations.switchTo(globex);

    // keycloak-orgs 0.203+ answers 204 to tokens=false; the recording is from an older version that
    // still returned tokens, which the client revokes.
    expect(switches).toHaveLength(1);
    expect(new URL(switches[0]!).searchParams.get('tokens')).toBe('false');
    const issued = (exchange(t, 7).response.json as { refresh_token: string }).refresh_token;
    expect(revoked).toHaveLength(1);
    const fields = Object.fromEntries(decodeForm(revoked[0]!.body ?? ''));
    expect(fields).toEqual({ client_id: ORG_CLIENT, token: issued, token_type_hint: 'refresh_token' });
    // Not DPoP-bound: no proof.
    expect(revoked[0]!.headers.DPoP).toBeUndefined();
    // The client refreshed its own tokens and never adopted the switch's.
    expect(kc.credentialsManager().snapshot?.refreshToken).not.toBe(issued);
    expect((accessTokenClaims(kc.credentialsManager().snapshot!)?.active_organization as { name?: string }).name).toBe('globex');
    await organizations.mine();
    await organizations.activeId();
    expect(transport.remaining).toBe(0);
  });

  it('a failed revoke does not fail the switch', async () => {
    const t = loadTranscript('OrganizationIT.olgaSwitchesHerActiveOrganization');
    const { kc } = replay(['OrganizationIT.olgaSwitchesHerActiveOrganization'], ORG_CLIENT, {
      range: [1, 8],
      intercept: (r) => (r.url.endsWith('/revoke') ? { status: 503, headers: {}, body: '' } : undefined),
    });
    const hint = t.exchanges[0]!.request.form?.account_hint as string;
    const { step } = await signIn(kc, 'olga', { accountHint: hint });
    await kc.credentialsManager().store(authorized(step).credentials);
    await kc.organizations().mine();
    await kc.organizations().activeId();
    await expect(kc.organizations().switchTo((exchange(t, 7).request.json as { id: string }).id)).resolves.toBeUndefined();
  });
});
