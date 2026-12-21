<script setup lang="ts">
import { t } from '../shared/i18n'
import { RouterLink } from 'vue-router'

import LoginForm from '../shared/components/LoginForm.vue'
</script>

<template>
  <LoginForm :title="t('administratorSignIn')" :identifier-label="t('usernameOrEmailAddress')">
    <p><RouterLink :to="{ name: 'forgot-password' }">{{ t('forgotPassword') }}</RouterLink></p>
  </LoginForm>
</template>
