<script setup lang="ts">
withDefaults(defineProps<{ as?: 'section' | 'article' | 'div' }>(), { as: 'section' })
</script>

<template>
  <component :is="as" class="card"><slot /></component>
</template>
