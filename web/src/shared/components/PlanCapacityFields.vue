<script setup lang="ts">
import type { components } from '../api/schema'

type Capacity = Pick<components['schemas']['ResellerPrivileges'], 'disk_mb' | 'bandwidth_gb' | 'max_sites' | 'max_databases'>

defineProps<{ capacity: Capacity; ceiling?: Capacity }>()
const emit = defineEmits<{ change: [key: keyof Capacity, value: number] }>()

const fields = [
  { key: 'disk_mb', label: 'Disk (MiB)', min: 1, max: 4294967295 },
  { key: 'bandwidth_gb', label: 'Bandwidth (GB)', min: 0, max: 2147483647 },
  { key: 'max_sites', label: 'Sites', min: 0, max: 2147483647 },
  { key: 'max_databases', label: 'Databases', min: 0, max: 2147483647 },
] as const

function update(key: keyof Capacity, event: globalThis.Event) {
  emit('change', key, (event.target as globalThis.HTMLInputElement).valueAsNumber)
}
</script>

<template>
  <div class="capacity-grid">
    <label v-for="field in fields" :key="field.key" class="field">
      {{ field.label }}
      <input type="number" :value="capacity[field.key]" :min="field.min" :max="ceiling?.[field.key] ?? field.max" required @input="update(field.key, $event)">
    </label>
  </div>
</template>

<style scoped>
.capacity-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 10rem), 1fr));
  gap: var(--space-3);
}
</style>
