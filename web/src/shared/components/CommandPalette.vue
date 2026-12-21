<script setup lang="ts">
import { ArrowUpRight, Search, X } from '@lucide/vue'
import { computed, nextTick, ref, watch } from 'vue'

import type { Command } from '../navigation'
import AppDialog from './AppDialog.vue'

const props = defineProps<{ commands: Command[] }>()
const emit = defineEmits<{ select: [command: Command]; close: [] }>()
const query = ref('')
const active = ref(0)
const results = computed(() => {
  const words = query.value.toLowerCase().trim().split(/\s+/)
  return props.commands.filter(({ label, keywords }) => words.every((word) => `${label} ${keywords ?? ''}`.toLowerCase().includes(word)))
})
const optionId = (index: number) => `command-option-${index}`
watch([query, results], () => { active.value = 0 }, { flush: 'sync' })

function navigate(event: globalThis.KeyboardEvent) {
  const count = results.value.length
  if (!count) return
  if (event.key === 'Enter') {
    event.preventDefault()
    emit('select', results.value[active.value])
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault()
    const step = event.key === 'ArrowDown' ? 1 : -1
    active.value = (active.value + step + count) % count
    void nextTick(() => globalThis.document?.getElementById(optionId(active.value))?.scrollIntoView?.({ block: 'nearest' }))
  }
}
</script>

<template>
  <AppDialog label="Command palette" class="command-dialog" @close="$emit('close')">
    <div class="command-search">
      <Search :size="20" aria-hidden="true" />
      <input
        v-model="query"
        role="combobox"
        aria-label="Find a page or action"
        aria-autocomplete="list"
        aria-controls="command-results"
        aria-expanded="true"
        :aria-activedescendant="results.length ? optionId(active) : undefined"
        placeholder="Find a page or action…"
        autofocus
        @keydown="navigate"
      >
      <kbd aria-hidden="true">Esc</kbd>
      <button class="command-dismiss icon-button ghost" type="button" aria-label="Close search" @click="$emit('close')">
        <X :size="18" aria-hidden="true" />
      </button>
    </div>
    <div id="command-results" class="command-results" role="listbox" aria-label="Pages and actions">
      <button
        v-for="(command, index) in results"
        :id="optionId(index)"
        :key="optionId(index)"
        type="button"
        class="command-option"
        role="option"
        :aria-selected="index === active"
        tabindex="-1"
        @click="$emit('select', command)"
      >
        <component :is="command.icon" :size="17" aria-hidden="true" />
        {{ command.label }}
        <ArrowUpRight v-if="command.action" class="command-action" :size="15" aria-hidden="true" />
      </button>
    </div>
    <p v-if="!results.length" class="command-empty" role="status">No matching pages or actions.</p>
    <footer class="command-footer"><span><kbd>↑</kbd> <kbd>↓</kbd> to move</span><span><kbd>↵</kbd> to open</span></footer>
  </AppDialog>
</template>

<style scoped>
.command-dismiss { display: none; }
@media (max-width: 899.98px) {
  .command-dismiss { display: inline-flex; }
}
</style>
