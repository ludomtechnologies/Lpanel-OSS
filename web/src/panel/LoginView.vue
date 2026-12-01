<script setup lang="ts">
import { RouterLink } from 'vue-router'

import LoginForm from '../shared/components/LoginForm.vue'
</script>

<template>
  <LoginForm title="Client sign-in" identifier-label="Email address or username">
    <template #help>
      <p class="actions">
        <RouterLink :to="{ name: 'forgot-password' }">Forgot your password?</RouterLink>
        <RouterLink :to="{ name: 'request-verification' }">Request a verification email</RouterLink>
      </p>
    </template>
  </LoginForm>
</template>
