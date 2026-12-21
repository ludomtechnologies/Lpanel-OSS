<script setup lang="ts">
import { ArrowUpRight, Search } from '@lucide/vue'
import { computed, nextTick, ref, watch } from 'vue'
import { useRouter } from 'vue-router'

import { commandKey, searchCommands } from '../command-search'
import type { Command } from '../navigation'
import { useResource } from '../resource'
import AppDialog from './AppDialog.vue'

const props = defineProps<{
  commands: (loaded: Command[]) => Command[]
  loadCommands?: (signal: globalThis.AbortSignal) => Promise<Command[]>
}>()
const emit = defineEmits<{ select: [command: Command]; close: [] }>()
const router = useRouter()
const query = ref('')
const active = ref(0)
const list = ref<globalThis.HTMLElement>()
const loaded = props.loadCommands ? useResource(props.loadCommands, 'Could not load site settings.', { timeoutMs: 5000 }) : null
const loading = computed(() => loaded?.pending.value ?? false)
const commands = computed(() => props.commands(loaded?.data.value ?? []))
const results = computed(() => searchCommands(commands.value, query.value).map((command) => ({
  command, key: commandKey(command, router.resolve(command.to).fullPath),
})))
const activeResult = computed(() => results.value[active.value])
const optionId = (index: number) => `command-option-${index}`
watch([query, results], ([value, next], [previous, old]) => {
  active.value = value !== previous || (!old.length && loading.value) ? 0
    : next.findIndex(({ key }) => key === old[active.value]?.key)
}, { flush: 'sync' })
watch(query, () => { if (list.value) list.value.scrollTop = 0 }, { flush: 'post' })

function navigate(event: globalThis.KeyboardEvent) {
  if (event.isComposing) return
  const count = results.value.length
  if (!count) return
  if (event.key === 'Enter') {
    event.preventDefault()
    if (activeResult.value) emit('select', activeResult.value.command)
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault()
    const step = event.key === 'ArrowDown' ? 1 : -1
    const start = active.value < 0 && step < 0 ? 0 : active.value
    active.value = (start + step + count) % count
    void nextTick(() => globalThis.document?.getElementById(optionId(active.value))?.scrollIntoView?.({ block: 'nearest' }))
  }
}
</script>

<template>
  <AppDialog label="Command palette" class="command-dialog" @close="$emit('close')">
    <label class="command-search">
      <Search :size="20" aria-hidden="true" />
      <input
        v-model="query"
        role="combobox"
        aria-label="Find pages, settings, and actions"
        aria-autocomplete="list"
        aria-controls="command-results"
        aria-expanded="true"
        :aria-activedescendant="activeResult ? optionId(active) : undefined"
        placeholder="Find pages, settings, and actions…"
        autofocus
        @keydown="navigate"
      >
      <kbd aria-hidden="true">Esc</kbd>
    </label>
    <div id="command-results" ref="list" class="command-results" role="listbox" aria-label="Pages, settings, and actions">
      <button
        v-for="({ command, key }, index) in results"
        :id="optionId(index)"
        :key="key"
        type="button"
        class="command-option"
        role="option"
        :aria-selected="index === active"
        tabindex="-1"
        @click="$emit('select', command)"
      >
        <component :is="command.icon" :size="17" aria-hidden="true" />
        <span>{{ command.label }}<small v-if="command.context" class="command-context">{{ command.context }}</small></span>
        <ArrowUpRight v-if="command.action" class="command-action" :size="15" aria-hidden="true" />
      </button>
    </div>
    <p v-if="query && loading" class="command-empty" role="status">Loading site settings…</p>
    <p v-else-if="query && loaded?.error.value" class="command-empty" role="status">Site settings are unavailable.</p>
    <p v-else-if="!results.length" class="command-empty" role="status">No matching pages, settings, or actions.</p>
    <footer class="command-footer"><span><kbd>↑</kbd> <kbd>↓</kbd> to move</span><span><kbd>↵</kbd> to open</span></footer>
  </AppDialog>
</template>
