<script setup lang="ts">
import { Copy } from '@lucide/vue'
import { ref } from 'vue'

const props = withDefaults(defineProps<{ text: string; label?: string }>(), { label: 'Copy' })
const status = ref('')
async function copy() {
  try {
    await globalThis.navigator.clipboard.writeText(props.text)
    status.value = 'Copied.'
  } catch {
    status.value = 'Select and copy the text manually.'
  }
}
</script>

<template>
  <span class="copy-control">
    <button type="button" @click="copy"><Copy :size="15" aria-hidden="true" /> {{ label }}</button>
    <small v-if="status" role="status">{{ status }}</small>
  </span>
</template>
