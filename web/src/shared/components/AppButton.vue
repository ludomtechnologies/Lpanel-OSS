<script setup lang="ts">
import { LoaderCircle } from '@lucide/vue'

withDefaults(defineProps<{
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
  type?: 'button' | 'submit' | 'reset'
  loading?: boolean
  disabled?: boolean
}>(), { variant: 'secondary', type: 'button' })
</script>

<template>
  <button
    :type="type"
    :class="variant === 'danger' ? 'danger-solid' : variant"
    :disabled="disabled || loading"
    :aria-busy="loading || undefined"
  >
    <LoaderCircle v-if="loading" class="button-spinner" :size="16" aria-hidden="true" />
    <slot />
  </button>
</template>

<style scoped>
.button-spinner { animation: spin .85s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
</style>
