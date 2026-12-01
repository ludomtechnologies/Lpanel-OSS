<script setup lang="ts">
import { RouterLink } from 'vue-router'

import { useLandingSite } from './site'

defineProps<{ title: string; message?: string; verificationRecovery?: boolean }>()
const { data: site } = useLandingSite()
</script>

<template>
  <section class="landing-card landing-notice">
    <h1>{{ title }}</h1>
    <p v-if="message">{{ message }}</p>
    <p v-if="verificationRecovery && site?.panel_url">
      <a :href="`${site.panel_url}request-verification`" referrerpolicy="no-referrer">Request a new verification email</a>
    </p>
    <RouterLink :to="{ name: 'home' }">Back to hosting plans</RouterLink>
  </section>
</template>
