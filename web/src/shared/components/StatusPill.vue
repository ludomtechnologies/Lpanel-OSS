<script setup lang="ts">
defineProps<{ tone?: 'success' | 'warning' | 'danger' | 'info' }>()
</script>

<template>
  <span class="badge" :class="tone"><slot /></span>
</template>
