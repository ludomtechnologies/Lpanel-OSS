<script setup lang="ts" generic="T">
import { AlignJustify, Rows3, Search } from '@lucide/vue'
import { computed, ref, watch } from 'vue'

import { useTableDensity } from '../preferences'

const props = defineProps<{
  label: string
  rows?: readonly T[]
  searchText?: (row: T) => string
  sortText?: (row: T) => string
  pageSize?: number
  serverPage?: boolean
  compact?: boolean
}>()
const density = useTableDensity()
const search = ref('')
const order = ref('default')
const page = ref(1)
const matching = computed(() => {
  const query = search.value.trim().toLowerCase()
  const filter = props.searchText
  const sort = props.sortText
  const rows = props.rows ?? []
  const matches = query && filter ? rows.filter((row) => filter(row).toLowerCase().includes(query)) : rows
  if (!sort || order.value === 'default') return matches
  const direction = order.value === 'ascending' ? 1 : -1
  return [...matches].sort((a, b) => direction * sort(a).localeCompare(sort(b), undefined, { numeric: true }))
})
const size = computed(() => props.serverPage ? Math.max(1, matching.value.length) : props.pageSize ?? 25)
const pageCount = computed(() => Math.max(1, Math.ceil(matching.value.length / size.value)))
const start = computed(() => (page.value - 1) * size.value)
const visible = computed(() => matching.value.slice(start.value, start.value + size.value))
watch([search, order, () => props.rows], () => { page.value = 1 })
watch(pageCount, (count) => { page.value = Math.min(page.value, count) })
</script>

<template>
  <div class="table-layout">
    <div v-if="!compact || searchText || sortText || $slots.filters" class="table-toolbar">
      <label v-if="searchText" class="table-search">
        <Search :size="16" aria-hidden="true" />
        <input v-model="search" type="search" :aria-label="`Search ${label.toLowerCase()}${serverPage ? ' on this page' : ''}`" :placeholder="serverPage ? 'Search this page' : `Search ${label.toLowerCase()}`">
      </label>
      <slot name="filters" />
      <label v-if="sortText" class="table-sort">
        <span class="sr-only">Sort {{ label.toLowerCase() }}</span>
        <select v-model="order">
          <option value="default">Default order</option>
          <option value="ascending">Name A–Z</option>
          <option value="descending">Name Z–A</option>
        </select>
      </label>
      <div v-if="!compact" class="segmented table-density" role="group" :aria-label="`${label} table density`">
        <button type="button" :aria-pressed="density === 'comfortable'" @click="density = 'comfortable'">
          <Rows3 :size="14" aria-hidden="true" /> Comfortable
        </button>
        <button type="button" :aria-pressed="density === 'compact'" @click="density = 'compact'">
          <AlignJustify :size="14" aria-hidden="true" /> Compact
        </button>
      </div>
    </div>
    <div v-if="!rows || visible.length" class="data-table" :data-density="compact ? 'compact' : density" role="region" :aria-label="label" tabindex="0">
      <table :aria-label="label" role="table">
        <slot :rows="visible" />
      </table>
    </div>
    <div v-else class="empty-state" role="status">
      <h3>No matching {{ label.toLowerCase() }}</h3>
      <p>Try changing your search or filters.</p>
      <button v-if="search" type="button" @click="search = ''">Clear search</button>
    </div>
    <div v-if="rows && !serverPage && pageCount > 1" class="table-pagination">
      <span role="status">{{ start + 1 }}–{{ start + visible.length }} of {{ matching.length }}</span>
      <div class="actions">
        <button type="button" :disabled="page === 1" @click="page--">Previous</button>
        <button type="button" :disabled="page === pageCount" @click="page++">Next</button>
      </div>
    </div>
  </div>
</template>
