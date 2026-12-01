<script setup lang="ts">
import { useToasts } from '../toasts'

const toast = useToasts()
</script>

<template>
  <div class="toast" :class="{ 'toast-visible': toast.message, 'toast-error': toast.tone === 'error' }">
    <span role="status">{{ toast.message }}</span>
    <button v-if="toast.message" type="button" aria-label="Dismiss notification" @click="toast.dismiss">
      Dismiss
    </button>
  </div>
</template>
