<script setup lang="ts">
import { t } from '../i18n'
import RowActions from './RowActions.vue'

defineProps<{ title: string; description?: string; headingId?: string }>()
</script>

<template>
  <header class="page-header">
    <div>
      <h2 :id="headingId">{{ title }}</h2>
      <p v-if="description">{{ description }}</p>
    </div>
    <div v-if="$slots.default || $slots.secondary" class="page-header-actions actions">
      <slot />
      <RowActions v-if="$slots.secondary" class="page-overflow" :label="t('moreActionsForTitle', { title })"><slot name="secondary" /></RowActions>
    </div>
  </header>
</template>
