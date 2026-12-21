<script setup lang="ts">
import { t } from '../i18n'
import { Copy } from '@lucide/vue'
import { ref } from 'vue'

const props = defineProps<{ text: string; label?: string }>()
const status = ref('')
async function copy() {
  try {
    await globalThis.navigator.clipboard.writeText(props.text)
    status.value = t('copied')
  } catch {
    status.value = t('selectAndCopyTheTextManually')
  }
}
</script>

<template>
  <span class="copy-control">
    <button type="button" @click="copy"><Copy :size="15" aria-hidden="true" /> {{ label ?? t('copy') }}</button>
    <small v-if="status" role="status">{{ status }}</small>
  </span>
</template>
