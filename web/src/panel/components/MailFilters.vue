<script setup lang="ts">
import { t } from '../../shared/i18n'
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
    <h4>{{ t('mailFilters') }}</h4>
    <p v-if="filters.length">{{ t('filtersRunAfterSpamChecksTheFirst') }}</p>
    <fieldset v-for="(filter, index) in filters" :key="index" class="client-grid">
      <legend>{{ t('filterValue', { value: index + 1 }) }}</legend>
      <label class="field">{{ t('header') }}
        <select v-model="filter.header">
          <option value="subject">{{ t('subject') }}</option>
          <option value="from">{{ t('from') }}</option>
          <option value="to">{{ t('to') }}</option>
        </select>
      </label>
      <label class="field">{{ t('comparison') }}
        <select v-model="filter.comparison">
          <option value="contains">{{ t('contains') }}</option>
          <option value="is">{{ t('isExactly') }}</option>
        </select>
      </label>
      <label class="field">{{ t('matchText') }}
        <input v-model="filter.value" required maxlength="128">
      </label>
      <label class="field">{{ t('action') }}
        <select :value="filter.action.kind" @change="setAction(filter, ($event.target as HTMLSelectElement).value)">
          <option value="move">{{ t('moveToFolder') }}</option>
          <option value="keep">{{ t('keepInInbox') }}</option>
          <option value="discard">{{ t('discard') }}</option>
        </select>
      </label>
      <label v-if="filter.action.kind === 'move'" class="field">{{ t('folderName') }}
        <input v-model.trim="filter.action.folder" required maxlength="48" pattern="[A-Za-z0-9]([A-Za-z0-9 _\x2d]*[A-Za-z0-9_\x2d])?">
      </label>
      <div class="actions">
        <button type="button" :disabled="index === 0" @click="move(index, -1)">{{ t('moveFilterUp') }}</button>
        <button type="button" :disabled="index === filters.length - 1" @click="move(index, 1)">{{ t('moveFilterDown') }}</button>
        <button type="button" @click="filters.splice(index, 1)">{{ t('removeFilter') }}</button>
      </div>
    </fieldset>
    <div><button type="button" :disabled="filters.length >= 8" @click="addFilter">{{ t('addFilter') }}</button></div>
  </div>
</template>
