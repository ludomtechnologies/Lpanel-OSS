<script setup lang="ts">
defineProps<{ title: string; description: string; headingId?: string }>()
</script>

<template>
  <header class="page-header">
    <div>
      <h2 :id="headingId">{{ title }}</h2>
      <p>{{ description }}</p>
    </div>
    <div v-if="$slots.default" class="page-header-actions actions"><slot /></div>
  </header>
</template>
