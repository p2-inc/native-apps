/*
 * Account self-service for Keycloak, styled with shadcn-vue: the signed-in user's profile, sign-in
 * methods, devices and organization, on Keycloak's account REST API (and Phase Two's keycloak-orgs
 * for organizations). Each widget renders nothing while nobody is signed in. These files are yours.
 */
export { default as Credentials } from './Credentials.vue';
export { default as OrganizationSwitcher } from './OrganizationSwitcher.vue';
export { default as Profile } from './Profile.vue';
export { default as Sessions } from './Sessions.vue';
export type { AccountWidgetProps, CredentialsProps, OrganizationSwitcherProps } from './types';
