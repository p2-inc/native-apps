import { KcElement } from './base';

/**
 * `<kc-signed-in>` and `<kc-signed-out>`: show their children only while someone is (or nobody is)
 * signed in, for pages without a framework. Both stay hidden while the stored session is being
 * restored, so neither flashes on reload.
 */
abstract class KcVisibility extends KcElement {
  protected abstract get visible(): boolean;

  protected override createRenderRoot(): HTMLElement {
    // Children are the page's own content: render nothing over them.
    return document.createElement('div');
  }

  protected override updated(): void {
    this.hidden = !this.visible;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    this.hidden = !this.visible;
  }
}

export class KcSignedIn extends KcVisibility {
  protected override get visible(): boolean {
    return !this.restoring && this.isAuthenticated;
  }
}

export class KcSignedOut extends KcVisibility {
  protected override get visible(): boolean {
    return !this.restoring && !this.isAuthenticated;
  }
}
