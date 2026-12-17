<script setup lang="ts">
defineProps<{ busy: boolean; disabled?: boolean; label?: string; submit?: boolean }>()
defineEmits<{ discard: []; save: [] }>()
</script>

<template>
  <div class="settings-save actions" role="region" aria-label="Unsaved changes">
    <span class="settings-save-message">Unsaved changes</span>
    <button type="button" :disabled="busy" @click="$emit('discard')">Discard</button>
    <button v-if="submit" class="primary" type="submit" :disabled="busy || disabled">{{ busy ? 'Saving…' : (label ?? 'Save changes') }}</button>
    <button v-else class="primary" type="button" :disabled="busy || disabled" @click="$emit('save')">{{ busy ? 'Saving…' : (label ?? 'Save changes') }}</button>
  </div>
</template>
