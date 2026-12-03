<script setup lang="ts">
defineProps<{ label: string; used: number; limit: number; unit?: string }>()
const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
</script>

<template>
  <div>
    <div class="account-usage-label">
      <strong>{{ label }}</strong><small>{{ number.format(used) }} of {{ number.format(limit) }}{{ unit ? ` ${unit}` : '' }} used</small>
    </div>
    <progress
      v-if="limit > 0"
      :value="Math.min(used, limit)"
      :max="limit"
      :class="{ 'over-limit': used > limit }"
      :aria-label="`${label} usage`"
      :aria-valuetext="`${number.format(used)} of ${number.format(limit)}${unit ? ` ${unit}` : ''} used`"
    />
  </div>
</template>
