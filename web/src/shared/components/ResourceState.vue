<script setup lang="ts">
import { t } from '../i18n'
defineProps<{ pending: boolean; error: string }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div v-if="error" class="resource-state">
    <p class="error" role="alert">{{ error }}</p>
    <button type="button" @click="$emit('retry')">{{ t('retry') }}</button>
  </div>
  <p v-else-if="pending" class="resource-state" role="status">{{ t('loading') }}</p>
  <slot v-else />
</template>
