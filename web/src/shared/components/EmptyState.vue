<script setup lang="ts">
import { Inbox } from '@lucide/vue'

defineProps<{ title: string; text?: string }>()
</script>

<template>
  <div class="empty-state">
    <span class="state-icon" aria-hidden="true"><Inbox :size="20" /></span>
    <h3>{{ title }}</h3>
    <p v-if="text">{{ text }}</p>
    <slot />
  </div>
</template>
