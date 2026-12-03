<script setup lang="ts">
defineProps<{ label: string }>()
</script>

<template>
  <div class="data-table" role="region" :aria-label="label" tabindex="0">
    <table :aria-label="label" role="table">
      <slot />
    </table>
  </div>
</template>
