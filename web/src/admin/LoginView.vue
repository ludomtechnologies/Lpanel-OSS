<script setup lang="ts">
import { RouterLink } from 'vue-router'

import LoginForm from '../shared/components/LoginForm.vue'
</script>

<template>
  <LoginForm title="Administrator sign-in" identifier-label="Username or email address">
    <p><RouterLink :to="{ name: 'forgot-password' }">Forgot password?</RouterLink></p>
  </LoginForm>
</template>
