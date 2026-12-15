<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import { readSchedule, scheduleExpression, weekdays } from '../schedule'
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
    <label class="field">How often?
      <select v-model="type" @change="update">
        <option value="hour">Every hour</option>
        <option value="day">Every day</option>
        <option value="week">Every week</option>
        <option value="custom">Custom schedule</option>
      </select>
    </label>
    <label v-if="type === 'hour'" class="field">Minute past the hour
      <input v-model.number="minute" type="number" min="0" max="59" required @change="update">
    </label>
    <label v-if="type === 'day' || type === 'week'" class="field">Time (UTC)
      <input v-model="time" type="time" required @change="update">
    </label>
    <label v-if="type === 'week'" class="field">Day of the week
      <select v-model.number="day" @change="update"><option v-for="(name, index) in weekdays" :key="name" :value="index">{{ name }}</option></select>
    </label>
    <details class="easy-advanced" :open="advancedOpen" @toggle="advancedOpen = ($event.target as HTMLDetailsElement).open">
      <summary>Advanced schedule</summary>
      <label class="field">Schedule expression
        <input v-model.trim="schedule" required maxlength="96" placeholder="*/15 * * * *">
        <small>Cron uses five fields for minute, hour, day, month, and weekday.</small>
      </label>
    </details>
  </div>
</template>
