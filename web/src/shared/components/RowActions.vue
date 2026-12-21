<script setup lang="ts">
import { t } from '../i18n'
import { Ellipsis } from '@lucide/vue'
import { ref } from 'vue'

defineProps<{ label: string }>()
const disclosure = ref<globalThis.HTMLDetailsElement>()
const trigger = ref<globalThis.HTMLElement>()

function close(event: globalThis.KeyboardEvent) {
  if (!disclosure.value?.open) return
  event.stopPropagation()
  disclosure.value.open = false
  trigger.value?.focus()
}
</script>

<template>
  <details ref="disclosure" class="row-actions" @keydown.esc="close">
    <summary ref="trigger" :aria-label="label"><Ellipsis :size="17" aria-hidden="true" /> {{ t('actions') }}</summary>
    <div class="actions"><slot /></div>
  </details>
</template>
