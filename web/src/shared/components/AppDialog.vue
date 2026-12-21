<script setup lang="ts">
import { t } from '../i18n'
import { X } from '@lucide/vue'
import { onBeforeUnmount, onMounted, ref } from 'vue'

defineProps<{ label: string; closeButton?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const dialog = ref<globalThis.HTMLDialogElement>()

onMounted(() => dialog.value?.showModal?.())
onBeforeUnmount(() => dialog.value?.close?.())

function dismiss(event: globalThis.Event) {
  event.preventDefault()
  emit('close')
}

function keepFocus(event: globalThis.KeyboardEvent) {
  const modal = dialog.value
  if (!modal) return
  const focusable = [...modal.querySelectorAll<globalThis.HTMLElement>(
    'a[href], button, input, select, textarea, summary, [tabindex]',
  )].filter((element) => element.tabIndex >= 0 && !element.matches(':disabled') && element.getClientRects().length)
  const active = modal.ownerDocument.activeElement
  const edge = event.shiftKey ? focusable[0] : focusable.at(-1)
  if (active !== edge && modal.contains(active)) return
  event.preventDefault()
  const next = event.shiftKey ? focusable.at(-1) : focusable[0]
  next?.focus()
}
</script>

<template>
  <dialog ref="dialog" class="app-dialog" :aria-label="label" @cancel="dismiss" @keydown.tab="keepFocus">
    <div class="dialog-body">
      <button v-if="closeButton" class="icon-button ghost dialog-close" type="button" :aria-label="t('closeDialog')" @click="$emit('close')">
        <X :size="18" aria-hidden="true" />
      </button>
      <slot />
    </div>
  </dialog>
</template>
