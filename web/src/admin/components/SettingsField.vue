<script setup lang="ts">
defineProps<{ label: string; help?: string }>()
</script>

<template>
  <label class="settings-field">
    <span class="settings-field-label">
      <strong>{{ label }}</strong>
      <small v-if="help">{{ help }}</small>
    </span>
    <span class="settings-field-control"><slot /></span>
  </label>
</template>
