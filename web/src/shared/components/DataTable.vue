<script setup lang="ts">
import { AlignJustify, Rows3 } from '@lucide/vue'

import { useTableDensity } from '../preferences'

defineProps<{ label: string }>()
const density = useTableDensity()
</script>

<template>
  <div class="table-layout">
    <div class="table-toolbar">
      <div class="segmented table-density" role="group" :aria-label="`${label} table density`">
        <button type="button" :aria-pressed="density === 'comfortable'" @click="density = 'comfortable'">
          <Rows3 :size="14" aria-hidden="true" /> Comfortable
        </button>
        <button type="button" :aria-pressed="density === 'compact'" @click="density = 'compact'">
          <AlignJustify :size="14" aria-hidden="true" /> Compact
        </button>
      </div>
    </div>
    <div class="data-table" :data-density="density" role="region" :aria-label="label" tabindex="0">
      <table :aria-label="label" role="table">
        <slot />
      </table>
    </div>
  </div>
</template>
