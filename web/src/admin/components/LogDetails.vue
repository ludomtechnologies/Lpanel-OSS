<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed } from 'vue'

import CopyText from '../../shared/components/CopyText.vue'

const props = defineProps<{ fields: Record<string, unknown> }>()
const groups = computed(() => {
  const { before, after, ...metadata } = props.fields
  function entries(value: unknown): [string, unknown][] {
    if (value === undefined) return []
    if (value && typeof value === 'object' && !Array.isArray(value)) return Object.entries(value)
    return [[t('value'), value]]
  }
  return [
    { label: t('before'), entries: entries(before) },
    { label: t('after'), entries: entries(after) },
    { label: t('metadata'), entries: entries(metadata) },
  ].filter((group) => group.entries.length > 0)
})

function display(value: unknown) {
  if (value === null || value === undefined) return '—'
  return typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value)
}
</script>

<template>
  <div class="log-details">
    <div v-for="group in groups" :key="group.label" class="log-detail-group">
      <h3>{{ group.label }}</h3>
      <dl>
        <template v-for="[key, value] in group.entries" :key="key">
          <dt>{{ key.replaceAll('_', ' ') }}</dt>
          <dd><pre>{{ display(value) }}</pre></dd>
        </template>
      </dl>
    </div>
    <p v-if="!groups.length">{{ t('noDetailsWereRecorded') }}</p>
    <CopyText v-else :text="JSON.stringify(fields, null, 2)" :label="t('copyJson')" />
  </div>
</template>
