<script setup lang="ts">
import { RouterLink } from 'vue-router'

import { useLandingSite } from './site'

defineProps<{ title: string; message?: string; signupRecovery?: boolean }>()
const { data: site } = useLandingSite()
</script>

<template>
  <section class="landing-card landing-notice">
    <h1>{{ title }}</h1>
    <p v-if="message">{{ message }}</p>
    <p v-if="signupRecovery && site?.signups_open">
      If the email is missing or the link has expired, submit the signup again with the same email address.
    </p>
    <RouterLink :to="{ name: 'home' }">{{ site?.signups_open ? 'Back to hosting plans' : 'Back to home' }}</RouterLink>
  </section>
</template>
