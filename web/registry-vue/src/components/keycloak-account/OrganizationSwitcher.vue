<script setup lang="ts">
import { computed, ref, shallowRef, useId } from 'vue';
import { describeError, organizationsUnavailable, type Organization } from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { cn } from 'cn';
import { NativeSelect } from '@/components/keycloak-challenges';
import { Label } from '@/components/ui/label';
import { useAccountResource, useWidgetStrings } from './composables';
import type { OrganizationSwitcherProps } from './types';

/*
 * The user's organizations (Phase Two's keycloak-orgs) as a select, for a header or a sidebar.
 * Switching refreshes the tokens so `active_organization` follows. Renders nothing without
 * organizations or without the extension.
 */
const props = defineProps<OrganizationSwitcherProps>();
/** `switched`: after the active organization changed (the tokens already carry it). */
const emit = defineEmits<{ switched: [organization: Organization] }>();

const { kc, isAuthenticated } = useKeycloak();
const strings = useWidgetStrings(props);
const resource = useAccountResource(async () => {
  const orgs = kc.organizations();
  const [mine, activeId] = await Promise.all([orgs.mine(), orgs.activeId()]);
  return { mine, activeId };
});
const id = `kc-${useId()}-organization`;
const switching = ref(false);
const taskError = shallowRef<unknown>();
const shown = computed(
  () => isAuthenticated.value && !organizationsUnavailable(resource.error.value) && resource.data.value !== undefined && resource.data.value.mine.length > 0
);

async function switchTo(orgId: string | undefined) {
  const org = resource.data.value?.mine.find((o) => o.id === orgId);
  if (org === undefined) return;
  switching.value = true;
  taskError.value = undefined;
  try {
    await kc.organizations().switchTo(org.id);
    resource.reload();
    emit('switched', org);
  } catch (error) {
    taskError.value = error;
  } finally {
    switching.value = false;
  }
}
</script>

<template>
  <div v-if="shown && resource.data.value" :class="cn('grid gap-2', props.class)" data-kc-widget="organization-switcher">
    <Label :for="id" class="sr-only">{{ strings.activeOrganization }}</Label>
    <NativeSelect :id="id" :model-value="resource.data.value.activeId ?? ''" :disabled="switching" @update:model-value="switchTo">
      <option v-if="resource.data.value.activeId === undefined" value="" disabled>{{ strings.noOrganization }}</option>
      <option v-for="o in resource.data.value.mine" :key="o.id" :value="o.id">{{ o.displayName || o.name }}</option>
    </NativeSelect>
    <p v-if="taskError !== undefined" role="alert" class="text-destructive text-sm">{{ describeError(strings, taskError) }}</p>
  </div>
</template>
