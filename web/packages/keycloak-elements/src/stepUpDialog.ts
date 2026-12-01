import type { KeycloakWeb, LoginResult, StepUpRequest } from '@p2-inc/keycloak-web';

/**
 * Lets `kc.fetch` step up: when a resource server answers RFC 9470
 * `insufficient_user_authentication`, a modal `<dialog>` with `<kc-step-up>` asks for the requested
 * level, and the request is retried once it succeeded. One dialog at a time; a second request waits
 * for the first one's outcome. `configure()` installs it unless `stepUpDialog: false`.
 */
export function installStepUpDialog(kc: KeycloakWeb): void {
  let pending: Promise<boolean> | undefined;
  kc.setStepUpHandler((request) => {
    pending ??= showStepUpDialog(kc, request).finally(() => {
      pending = undefined;
    });
    return pending;
  });
}

/** Shows the step-up dialog once; resolves `true` when the step-up succeeded. */
export function showStepUpDialog(kc: KeycloakWeb, request: Pick<StepUpRequest, 'acrValues' | 'maxAge'>): Promise<boolean> {
  return new Promise((resolve) => {
    const dialog = document.createElement('dialog');
    dialog.setAttribute('data-kc-part', 'step-up-dialog');
    const stepUp = document.createElement('kc-step-up') as HTMLElement & { kc?: KeycloakWeb };
    stepUp.kc = kc;
    if (request.acrValues !== undefined) stepUp.setAttribute('acr-values', request.acrValues);
    if (request.maxAge !== undefined) stepUp.setAttribute('max-age', String(request.maxAge));
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      if (dialog.open) dialog.close();
      dialog.remove();
      resolve(ok);
    };
    stepUp.addEventListener('kc-result', (e) => finish((e as CustomEvent<LoginResult>).detail.kind === 'authorized'));
    dialog.addEventListener('cancel', () => finish(false));
    dialog.append(stepUp);
    document.body.append(dialog);
    if (typeof dialog.showModal === 'function') dialog.showModal();
  });
}
