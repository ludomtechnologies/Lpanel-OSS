<script setup lang="ts">
import { CircleAlert } from '@lucide/vue'

import Button from './AppButton.vue'

defineProps<{ message: string }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div class="resource-state error-state">
    <span class="state-icon" aria-hidden="true"><CircleAlert :size="19" /></span>
    <p class="error" role="alert">{{ message }}</p>
    <Button @click="$emit('retry')">Retry</Button>
  </div>
</template>
