<script setup lang="ts">
defineProps<{ title: string }>()
</script>

<template>
  <main class="page">
    <header class="page-header">
      <h1>{{ title }}</h1>
      <slot name="actions" />
    </header>
    <slot />
  </main>
</template>
