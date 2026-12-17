<script setup lang="ts">
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { StepUpBoundary } from '@p2-inc/keycloak-web-vue-components';
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog';
import StepUp from './StepUp.vue';

/*
 * Lets `kc.fetch` step up: when your API answers RFC 9470 `insufficient_user_authentication`, a
 * dialog asks for the stronger sign-in and the request is retried. Put it around your app, under
 * the `createKeycloak` plugin.
 */
const { strings } = useKeycloak();
</script>

<template>
  <StepUpBoundary>
    <template #default><slot /></template>
    <template #step-up="{ request, done }">
      <Dialog :open="true" @update:open="(open) => !open && done(false)">
        <DialogContent>
          <DialogTitle class="sr-only">{{ strings.confirmItsYou }}</DialogTitle>
          <StepUp bare :acr-values="request.acrValues" :max-age="request.maxAge" @result="(r) => done(r.kind === 'authorized')" />
        </DialogContent>
      </Dialog>
    </template>
  </StepUpBoundary>
</template>
