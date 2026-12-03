import type { LoginParameters } from '@p2-inc/keycloak-web';

/**
 * `?prompt=` and `?account_hint=` from the page's URL, for the sign-in: `?prompt=select_account`
 * asks a user with several organizations to choose one, `?account_hint=<organization id>` signs in
 * to that one (the `demo-native-org` client, `VITE_KEYCLOAK_CLIENT_ID=demo-native-org`).
 */
export function urlLoginParameters(search: string = window.location.search): LoginParameters | undefined {
  const query = new URLSearchParams(search);
  const prompt = query.get('prompt') || undefined;
  const accountHint = query.get('account_hint') || undefined;
  if (prompt === undefined && accountHint === undefined) return undefined;
  return { ...(prompt !== undefined && { prompt }), ...(accountHint !== undefined && { accountHint }) };
}
