<script setup lang="ts">
import { computed, ref, shallowRef } from 'vue';
import { Loader2Icon } from '@lucide/vue';
import {
  describeError,
  errorMessage,
  fieldMessage,
  keycloakMessage,
  profileUpdate,
  profileValues,
  ProfileError,
  type AccountProfile,
  type KeycloakMessage,
} from '@p2-inc/keycloak-web';
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { Button } from '@/components/ui/button';
import { titleOr, useAccountResource, useWidgetStrings } from './composables';
import ErrorAlert from './ErrorAlert.vue';
import ProfileField from './ProfileField.vue';
import type { AccountWidgetProps } from './types';
import WidgetCard from './WidgetCard.vue';

// The user's profile as the realm's declarative user profile defines it; Keycloak validates on save.
const props = defineProps<AccountWidgetProps>();
/** `saved`: after Keycloak accepted the changes. */
const emit = defineEmits<{ saved: [profile: AccountProfile] }>();

const { kc, isAuthenticated } = useKeycloak();
const strings = useWidgetStrings(props);
const resource = useAccountResource(() => kc.account().profile());
const saved = shallowRef<AccountProfile>();
const edits = ref<Record<string, string[]>>({});
const errors = ref<Record<string, KeycloakMessage[]>>({});
const status = ref<'idle' | 'saving' | 'saved'>('idle');
const saveError = shallowRef<unknown>();
const profile = computed(() => saved.value ?? resource.data.value);
const values = computed(() => ({ ...(profile.value === undefined ? {} : profileValues(profile.value)), ...edits.value }));
const message = (m: KeycloakMessage[] | undefined) => fieldMessage(strings.value, m);
const formError = computed(() => message(errors.value['']));

async function save() {
  const current = profile.value;
  if (current === undefined) return;
  status.value = 'saving';
  errors.value = {};
  saveError.value = undefined;
  try {
    await kc.account().updateProfile(profileUpdate(current, values.value));
    const reread = await kc.account().profile();
    saved.value = reread;
    edits.value = {};
    status.value = 'saved';
    emit('saved', reread);
  } catch (error) {
    status.value = 'idle';
    if (error instanceof ProfileError) errors.value = error.fieldErrors;
    else saveError.value = error;
  }
}

function change(name: string, v: string[]) {
  status.value = 'idle';
  edits.value = { ...edits.value, [name]: v };
}
</script>

<template>
  <WidgetCard
    v-if="isAuthenticated"
    widget="profile"
    :title="titleOr(title, strings.profileTitle)"
    :description="description"
    :class="props.class"
    :strings="strings"
    :loading="resource.loading.value"
    :error="resource.error.value"
    :reload="resource.reload"
  >
    <form v-if="profile !== undefined" class="grid gap-4" novalidate @submit.prevent="save()">
      <ProfileField
        v-for="m in profile.metadata"
        :key="m.name"
        :metadata="m"
        :label="keycloakMessage(strings, m.displayName)"
        :values="values[m.name] ?? []"
        :error="message(errors[m.name])"
        :disabled="status === 'saving'"
        @change="(v) => change(m.name, v)"
      />
      <ErrorAlert v-if="formError">{{ formError }}</ErrorAlert>
      <ErrorAlert v-if="saveError !== undefined">{{ describeError(strings, saveError) }}</ErrorAlert>
      <ErrorAlert v-if="Object.keys(errors).length > 0 && !formError">{{ errorMessage(strings, 'invalid_profile') }}</ErrorAlert>
      <div class="flex items-center gap-3">
        <Button type="submit" :disabled="status === 'saving'">
          <Loader2Icon v-if="status === 'saving'" class="animate-spin" />
          {{ strings.save }}
        </Button>
        <p v-if="status === 'saved'" class="text-muted-foreground text-sm" role="status">{{ strings.saved }}</p>
      </div>
    </form>
  </WidgetCard>
</template>
