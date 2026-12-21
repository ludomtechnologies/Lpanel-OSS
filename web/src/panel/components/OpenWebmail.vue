<script setup lang="ts">
defineProps<{ url: string | null | undefined }>()
</script>

<template>
  <a v-if="url" class="button-link" :href="url" target="_blank" rel="noopener noreferrer">Open webmail</a>
</template>
