/** @jsxImportSource vue */
import { fireEvent, screen } from '@testing-library/dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { nextTick } from 'vue';
import { KeycloakWeb, MemoryStore, type StepUpRequest } from '@p2-inc/keycloak-web';
import { StepUpBoundary, type StepUpSlotProps } from '../src';
import { cleanup, flush, renderWith } from './support';

afterEach(cleanup);

function setup() {
  // A server that never answers.
  const kc = KeycloakWeb.configure({
    issuer: 'http://localhost:1/realms/demo',
    clientId: 'demo-web',
    transport: { send: () => new Promise(() => {}) },
    storage: new MemoryStore(),
    onWarning: () => {},
  });
  const setStepUpHandler = vi.spyOn(kc, 'setStepUpHandler');
  const handler = () => {
    const h = setStepUpHandler.mock.calls.at(-1)?.[0];
    if (h === undefined) throw new Error('no step-up handler');
    return h;
  };
  return { kc, setStepUpHandler, handler };
}

const REQUEST: StepUpRequest = { acrValues: 'gold', url: 'https://api.example.com/payments', method: 'POST' };

describe('<StepUpBoundary>', () => {
  it('shows the #step-up slot for a step-up, queues a second one behind it, and settles both with the outcome', async () => {
    const s = setup();
    renderWith(s.kc, () => (
      <StepUpBoundary>
        {{
          default: () => [<p>app</p>],
          'step-up': ({ request, done }: StepUpSlotProps) => [
            <div data-testid="step-up">
              {request.acrValues}
              <button onClick={() => done(true)}>Done</button>
            </div>,
          ],
        }}
      </StepUpBoundary>
    ));
    await flush();
    expect(screen.getByText('app')).toBeTruthy();
    expect(screen.queryByTestId('step-up')).toBeNull();

    const first = s.handler()(REQUEST);
    const second = s.handler()({ ...REQUEST, url: 'https://api.example.com/refunds' });
    await flush();
    expect(screen.getAllByTestId('step-up')).toHaveLength(1);
    expect(screen.getByTestId('step-up').textContent).toContain('gold');

    fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    await expect(first).resolves.toBe(true);
    await expect(second).resolves.toBe(true);
    await flush();
    expect(screen.queryByTestId('step-up')).toBeNull();
  });

  it('defaults to a <dialog> with <StepUp>, teleported to the body, and removes the handler on unmount', async () => {
    const s = setup();
    const wrapper = renderWith(s.kc, () => (
      <div id="app-root">
        <StepUpBoundary>{{ default: () => [<p>app</p>] }}</StepUpBoundary>
      </div>
    ));
    await flush();
    const outcome = s.handler()(REQUEST);
    await nextTick();
    const dialog = document.querySelector('dialog[data-kc-part="step-up-dialog"]');
    expect(dialog).not.toBeNull();
    expect(dialog!.closest('#app-root')).toBeNull();
    expect(dialog!.querySelector('[data-kc-root]')).not.toBeNull();
    // Nobody is signed in here, so the step-up fails: the request is not retried and the dialog closes.
    await expect(outcome).resolves.toBe(false);
    await flush();
    expect(document.querySelector('dialog[data-kc-part="step-up-dialog"]')).toBeNull();
    wrapper.unmount();
    expect(s.setStepUpHandler).toHaveBeenLastCalledWith(undefined);
  });

  it('settles the step-up with false when the dialog is cancelled (Escape)', async () => {
    const s = setup();
    renderWith(s.kc, () => <StepUpBoundary>{{ default: () => [<p>app</p>] }}</StepUpBoundary>);
    await flush();
    const outcome = s.handler()(REQUEST);
    await nextTick();
    fireEvent(document.querySelector('dialog[data-kc-part="step-up-dialog"]')!, new Event('cancel'));
    await expect(outcome).resolves.toBe(false);
  });
});
