<script setup lang="ts">
defineProps<{ pending: boolean; error: string }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div v-if="error" class="admin-empty">
    <p class="error" role="alert">{{ error }}</p>
    <button type="button" @click="$emit('retry')">Retry</button>
  </div>
  <p v-else-if="pending" class="admin-empty" role="status">Loading…</p>
  <slot v-else />
</template>
