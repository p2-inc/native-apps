import { describe, expect, it } from 'vitest';
import * as state from '@p2-inc/keycloak-web-vue';
import * as components from '../src';

describe('re-exports of @p2-inc/keycloak-web-vue', () => {
  it('are the same objects, so one import gives the plugin, the provider and the composable', () => {
    expect(components.createKeycloak).toBe(state.createKeycloak);
    expect(components.provideKeycloak).toBe(state.provideKeycloak);
    expect(components.useKeycloak).toBe(state.useKeycloak);
  });

  it('cover every runtime export of @p2-inc/keycloak-web-vue', () => {
    const missing = Object.keys(state).filter((name) => !(name in components));
    expect(missing).toEqual([]);
  });
});

// The types too: each is assignable both ways.
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const sameState: Same<components.KeycloakState, state.KeycloakState> = true;
const sameOptions: Same<components.KeycloakVueOptions, state.KeycloakVueOptions> = true;
void sameState;
void sameOptions;
