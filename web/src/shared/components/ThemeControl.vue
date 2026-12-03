<script setup lang="ts">
import { SunMoon } from '@lucide/vue'

const theme = defineModel<'light' | 'dark' | 'system'>({ required: true })
</script>

<template>
  <label class="theme-control">
    <SunMoon :size="17" aria-hidden="true" />
    <select v-model="theme" aria-label="Color theme" title="Color theme">
      <option value="system">System</option>
      <option value="light">Light</option>
      <option value="dark">Dark</option>
    </select>
  </label>
</template>
