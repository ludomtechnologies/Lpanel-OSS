<script setup lang="ts">
import type { Component } from 'vue'

import Card from './PanelCard.vue'

defineProps<{ label: string; value: string | number; icon: Component; hint?: string; warning?: boolean }>()
</script>

<template>
  <Card as="article" class="stat-tile">
    <div class="stat-header">
      <h3>{{ label }}</h3>
      <span class="stat-icon" aria-hidden="true"><component :is="icon" :size="16" /></span>
    </div>
    <div class="stat-value"><slot name="value">{{ value }}</slot></div>
    <small v-if="hint" class="stat-hint" :class="{ warning }">{{ hint }}</small>
    <slot />
  </Card>
</template>
