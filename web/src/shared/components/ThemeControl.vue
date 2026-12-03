<script setup lang="ts">
import { Monitor, Moon, Sun } from '@lucide/vue'

const theme = defineModel<'light' | 'dark' | 'system'>({ required: true })
const options = [
  { value: 'light', label: 'Light', icon: Sun },
  { value: 'dark', label: 'Dark', icon: Moon },
  { value: 'system', label: 'System', icon: Monitor },
] as const
</script>

<template>
  <div class="segmented theme-control" role="group" aria-label="Color theme">
    <button
      v-for="option in options"
      :key="option.value"
      type="button"
      :aria-pressed="theme === option.value"
      :aria-label="option.label"
      :title="option.label"
      @click="theme = option.value"
    >
      <component :is="option.icon" :size="15" aria-hidden="true" />
    </button>
  </div>
</template>
