<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ label: string; percent: number | null; detail?: string; ring?: boolean }>()
const percent = computed(() => props.percent !== null && Number.isFinite(props.percent) ? Math.max(0, props.percent) : null)
const fill = computed(() => Math.min(percent.value ?? 0, 100))
const tone = computed(() => {
  if (percent.value === null) return undefined
  if (percent.value >= 90) return 'danger'
  return percent.value >= 70 ? 'warning' : 'success'
})
const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 })
const value = computed(() => percent.value === null ? '—' : `${number.format(Math.floor(percent.value * 10) / 10)}%`)
</script>

<template>
  <div class="usage-meter" :class="[{ 'usage-ring': ring }, tone]">
    <strong class="usage-label">{{ label }}</strong>
    <div
      class="usage-reading"
      :role="percent === null ? undefined : 'meter'"
      :aria-label="percent === null ? undefined : label"
      :aria-valuemin="percent === null ? undefined : 0"
      :aria-valuemax="percent === null ? undefined : 100"
      :aria-valuenow="percent === null ? undefined : fill"
      :aria-valuetext="percent === null ? undefined : value"
    >
      <svg v-if="ring" viewBox="0 0 92 92" aria-hidden="true">
        <circle class="meter-track" cx="46" cy="46" r="39" fill="none" stroke-width="7" />
        <circle
          v-if="fill > 0"
          class="meter-fill"
          cx="46" cy="46" r="39" fill="none" stroke-width="7" stroke-linecap="round"
          pathLength="100" :stroke-dasharray="`${fill} 100`" transform="rotate(-90 46 46)"
        />
      </svg>
      <svg v-else viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
        <rect class="meter-track" width="100" height="6" />
        <rect class="meter-fill" :width="fill" height="6" />
      </svg>
      <span class="meter-value" :aria-hidden="percent === null ? undefined : true">{{ value }}</span>
    </div>
    <small v-if="detail" class="meter-detail">{{ detail }}</small>
  </div>
</template>
