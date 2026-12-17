<script setup lang="ts">
import { computed, ref, useId } from 'vue';
import { challengeError } from '@p2-inc/keycloak-web';
import type { ChallengeProps } from '@p2-inc/keycloak-web-vue-components';
import { cn } from 'cn';
import { Label } from '@/components/ui/label';
import ChallengeForm from './ChallengeForm.vue';
import SubmitButton from './SubmitButton.vue';

// Organization choice (keycloak-orgs, spec/03 §4.20): asked when the user belongs to several.
const props = defineProps<ChallengeProps<'organization_select'>>();
const selected = ref(props.challenge.params.activeId ?? props.challenge.params.organizations[0]?.id ?? '');
const name = `kc-${useId()}-organization`;
const error = computed(() => challengeError(props.strings, props.challenge));
</script>

<template>
  <ChallengeForm type="organization_select" @submit="submit({ kind: 'organizationSelect', organizationId: selected })">
    <p class="text-muted-foreground text-sm">{{ strings.chooseOrganizationSubtitle }}</p>
    <fieldset class="grid gap-2" :disabled="isSubmitting" :aria-invalid="error ? true : undefined">
      <legend class="mb-2 text-sm leading-none font-medium">{{ challenge.label ?? strings.chooseOrganization }}</legend>
      <Label
        v-for="o in challenge.params.organizations"
        :key="o.id"
        :data-kc-organization="o.id"
        :class="cn('rounded-md border px-3 py-2.5 font-normal', selected === o.id && 'border-primary bg-accent')"
      >
        <input v-model="selected" type="radio" class="accent-primary size-4" :name="name" :value="o.id" />
        {{ o.displayName ?? o.name }}
      </Label>
    </fieldset>
    <p v-if="error" role="alert" class="text-destructive text-sm">{{ error }}</p>
    <SubmitButton :busy="isSubmitting" :disabled="isSubmitting || selected === ''">{{ strings.continue }}</SubmitButton>
  </ChallengeForm>
</template>
