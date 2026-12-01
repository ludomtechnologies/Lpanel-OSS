<script setup lang="ts">
import { RouterLink } from 'vue-router'

defineProps<{ title: string; message?: string }>()
</script>

<template>
  <section class="landing-card landing-notice">
    <h1>{{ title }}</h1>
    <p v-if="message">{{ message }}</p>
    <RouterLink :to="{ name: 'home' }">Back to hosting plans</RouterLink>
  </section>
</template>
