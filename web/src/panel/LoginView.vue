<script setup lang="ts">
import { t } from '../shared/i18n'
import { RouterLink } from 'vue-router'

import LoginForm from '../shared/components/LoginForm.vue'
</script>

<template>
  <LoginForm :title="t('panelSignIn')" :identifier-label="t('emailAddressOrUsername')">
    <template #help>
      <p class="actions">
        <RouterLink :to="{ name: 'forgot-password' }">{{ t('forgotYourPassword') }}</RouterLink>
        <RouterLink :to="{ name: 'request-verification' }">{{ t('requestAVerificationEmail') }}</RouterLink>
      </p>
    </template>
  </LoginForm>
</template>
