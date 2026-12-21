<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import { readSchedule, scheduleExpression, weekdayLabels } from '../schedule'
const schedule = defineModel<string>({ required: true })
const initial = readSchedule(schedule.value)
const type = ref(initial.type)
const time = ref(initial.time)
const day = ref(initial.day)
const advancedOpen = ref(initial.type === 'custom')
const minute = computed({
  get: () => Number(time.value.split(':')[1]),
  set: (value: number) => { time.value = `00:${String(value).padStart(2, '0')}` },
})
watch(schedule, (value) => {
  const parsed = readSchedule(value)
  type.value = parsed.type
  if (parsed.type !== 'custom') {
    time.value = parsed.time
    day.value = parsed.day
  }
})
function update() {
  if (type.value === 'custom') advancedOpen.value = true
  else schedule.value = scheduleExpression(type.value, time.value, day.value)
}
</script>

<template>
  <div class="form-grid">
    <label class="field">{{ t('howOften') }}
      <select v-model="type" @change="update">
        <option value="hour">{{ t('everyHour') }}</option>
        <option value="day">{{ t('everyDay') }}</option>
        <option value="week">{{ t('everyWeek') }}</option>
        <option value="custom">{{ t('customSchedule') }}</option>
      </select>
    </label>
    <label v-if="type === 'hour'" class="field">{{ t('minutePastTheHour') }}
      <input v-model.number="minute" type="number" min="0" max="59" required @change="update">
    </label>
    <label v-if="type === 'day' || type === 'week'" class="field">{{ t('timeUtc') }}
      <input v-model="time" type="time" required @change="update">
    </label>
    <label v-if="type === 'week'" class="field">{{ t('dayOfTheWeek') }}
      <select v-model.number="day" @change="update"><option v-for="(name, index) in weekdayLabels()" :key="index" :value="index">{{ name }}</option></select>
    </label>
    <details class="easy-advanced" :open="advancedOpen" @toggle="advancedOpen = ($event.target as HTMLDetailsElement).open">
      <summary>{{ t('advancedSchedule') }}</summary>
      <label class="field">{{ t('scheduleExpression') }}
        <input v-model.trim="schedule" required maxlength="96" placeholder="*/15 * * * *">
        <small>{{ t('cronUsesFiveFieldsForMinuteHour') }}</small>
      </label>
    </details>
  </div>
</template>
