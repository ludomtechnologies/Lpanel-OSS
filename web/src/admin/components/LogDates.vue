<script setup lang="ts">
import { t } from '../../shared/i18n'

import { dateRanges } from '../activity'

const range = defineModel<string>('range', { required: true })
const first = defineModel<string>('first', { required: true })
const last = defineModel<string>('last', { required: true })
</script>

<template>
  <label class="field">{{ t('dateRange') }}
    <select v-model="range">
      <option v-for="option in dateRanges" :key="option.value" :value="option.value">{{ option.label }}</option>
    </select>
  </label>
  <template v-if="range === 'custom'">
    <label class="field">{{ t('from') }} <input v-model="first" type="date" :max="last || undefined"></label>
    <label class="field">{{ t('through') }} <input v-model="last" type="date" :min="first || undefined"></label>
  </template>
</template>
