<script setup lang="ts">
import type { ClientSchema } from '../api'

type Filter = ClientSchema['MailFilter']
const filters = defineModel<Filter[]>({ required: true })

function addFilter() {
  filters.value.push({ header: 'subject', comparison: 'contains', value: '', action: { kind: 'move', folder: '' } })
}

function setAction(filter: Filter, kind: string) {
  if (kind === 'move') filter.action = { kind, folder: '' }
  else if (kind === 'keep' || kind === 'discard') filter.action = { kind }
}

function move(index: number, offset: number) {
  const [filter] = filters.value.splice(index, 1)
  filters.value.splice(index + offset, 0, filter)
}
</script>

<template>
  <div class="client-form">
    <h4>Mail filters</h4>
    <p v-if="filters.length">Filters run after spam checks. The first match applies and skips the automatic reply.</p>
    <fieldset v-for="(filter, index) in filters" :key="index" class="client-grid">
      <legend>Filter {{ index + 1 }}</legend>
      <label class="field">Header
        <select v-model="filter.header">
          <option value="subject">Subject</option>
          <option value="from">From</option>
          <option value="to">To</option>
        </select>
      </label>
      <label class="field">Comparison
        <select v-model="filter.comparison">
          <option value="contains">Contains</option>
          <option value="is">Is exactly</option>
        </select>
      </label>
      <label class="field">Match text
        <input v-model="filter.value" required maxlength="128">
      </label>
      <label class="field">Action
        <select :value="filter.action.kind" @change="setAction(filter, ($event.target as HTMLSelectElement).value)">
          <option value="move">Move to folder</option>
          <option value="keep">Keep in Inbox</option>
          <option value="discard">Discard</option>
        </select>
      </label>
      <label v-if="filter.action.kind === 'move'" class="field">Folder name
        <input v-model.trim="filter.action.folder" required maxlength="48" pattern="[A-Za-z0-9]([A-Za-z0-9 _\x2d]*[A-Za-z0-9_\x2d])?">
      </label>
      <div class="actions">
        <button type="button" :disabled="index === 0" @click="move(index, -1)">Move filter up</button>
        <button type="button" :disabled="index === filters.length - 1" @click="move(index, 1)">Move filter down</button>
        <button type="button" @click="filters.splice(index, 1)">Remove filter</button>
      </div>
    </fieldset>
    <div><button type="button" :disabled="filters.length >= 8" @click="addFilter">Add filter</button></div>
  </div>
</template>
