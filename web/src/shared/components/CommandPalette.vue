<script setup lang="ts">
import { t } from '../i18n'
import { ArrowUpRight, Search, X } from '@lucide/vue'
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'

import { commandKey, searchCommands, type CommandSources } from '../command-search'
import type { Command, CommandFeature } from '../navigation'
import AppDialog from './AppDialog.vue'

const props = defineProps<{
  commands: (loaded: Command[], features: readonly CommandFeature[]) => Command[]
  useCommandSources?: () => CommandSources
}>()
const emit = defineEmits<{ select: [command: Command]; close: [] }>()
const router = useRouter()
const query = ref('')
const active = ref(0)
const list = ref<globalThis.HTMLElement>()
const loaded = props.useCommandSources?.()
const loading = computed(() => loaded?.pending.value ?? false)
const commands = computed(() => props.commands(loaded?.commands.value ?? [], loaded?.features.value ?? []))
const results = computed(() => searchCommands(commands.value, query.value).map((command) => ({
  command, key: commandKey(command, router.resolve(command.to).fullPath),
})))
const activeResult = computed(() => results.value[active.value])
const optionId = (index: number) => `command-option-${index}`
watch([query, results], ([value, next], [previous, old]) => {
  active.value = value !== previous || !old.length ? 0
    : next.findIndex(({ key }) => key === old[active.value]?.key)
}, { flush: 'sync' })
watch(query, () => { if (list.value) list.value.scrollTop = 0 }, { flush: 'post' })
watch([results, active], () => {
  if (activeResult.value) globalThis.document?.getElementById(optionId(active.value))?.scrollIntoView?.({ block: 'nearest' })
}, { flush: 'post' })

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
  }
}
</script>

<template>
  <AppDialog :label="t('commandPalette')" class="command-dialog" @close="$emit('close')">
    <div class="command-search">
      <Search :size="20" aria-hidden="true" />
      <input
        v-model="query"
        role="combobox"
        :aria-label="t('findPagesSettingsAndActions')"
        aria-autocomplete="list"
        aria-controls="command-results"
        aria-expanded="true"
        :aria-activedescendant="activeResult ? optionId(active) : undefined"
        :placeholder="t('findPagesSettingsAndActions2')"
        autofocus
        @keydown="navigate"
      >
      <kbd aria-hidden="true">{{ t('esc') }}</kbd>
      <button class="command-dismiss icon-button ghost" type="button" :aria-label="t('closeSearch')" @click="$emit('close')">
        <X :size="18" aria-hidden="true" />
      </button>
    </div>
    <div id="command-results" ref="list" class="command-results" role="listbox" :aria-label="t('pagesSettingsAndActions')">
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
    <p v-if="query && loading" class="command-empty" role="status">{{ t('loadingSiteSettings') }}</p>
    <p v-else-if="query && loaded?.error.value" class="command-empty" role="status">{{ t('siteSettingsAreUnavailable') }}</p>
    <p v-else-if="!results.length" class="command-empty" role="status">{{ t('noMatchingPagesSettingsOrActions') }}</p>
    <footer class="command-footer"><span><kbd>↑</kbd> <kbd>↓</kbd> {{ t('toMove') }}</span><span><kbd>↵</kbd> {{ t('toOpen') }}</span></footer>
  </AppDialog>
</template>

<style scoped>
.command-dismiss { display: none; }
@media (max-width: 899.98px) {
  .command-dismiss { display: inline-flex; }
}
</style>
