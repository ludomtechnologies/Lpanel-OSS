<script setup lang="ts">
import { t } from '../i18n'
import { Monitor, Moon, Sun } from '@lucide/vue'

const theme = defineModel<'light' | 'dark' | 'system'>({ required: true })
const options = [
  { value: 'light', get label() { return t('light') }, icon: Sun },
  { value: 'dark', get label() { return t('dark') }, icon: Moon },
  { value: 'system', get label() { return t('system') }, icon: Monitor },
] as const
</script>

<template>
  <div class="segmented theme-control" role="group" :aria-label="t('colorTheme')">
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
