<script setup lang="ts">
import { t } from '../i18n'
import type { components } from '../api/schema'

type RequiredCapacity = Pick<components['schemas']['ResellerPrivileges'], 'disk_mb' | 'bandwidth_gb' | 'max_sites' | 'max_databases'>

type Capacity = RequiredCapacity & Pick<components['schemas']['ResellerPrivileges'], 'inode_limit' | 'dedicated_ips'>

defineProps<{ capacity: Capacity; ceiling?: Capacity; totals?: boolean }>()
const emit = defineEmits<{
  change: [key: keyof RequiredCapacity | 'dedicated_ips', value: number]
  inodes: [value: number | null]
}>()

const fields = [
  { key: 'disk_mb', get label() { return t('diskMib') }, min: 1, max: 4294967295 },
  { key: 'bandwidth_gb', get label() { return t('bandwidthGb') }, min: 0, max: 2147483647 },
  { key: 'max_sites', get label() { return t('sites') }, min: 0, max: 2147483647 },
  { key: 'max_databases', get label() { return t('databases') }, min: 0, max: 2147483647 },
] as const

function update(key: keyof RequiredCapacity | 'dedicated_ips', event: globalThis.Event) {
  emit('change', key, (event.target as globalThis.HTMLInputElement).valueAsNumber)
}

function updateInodes(event: globalThis.Event) {
  const input = event.target as globalThis.HTMLInputElement
  emit('inodes', input.value === '' ? null : input.valueAsNumber)
}
</script>

<template>
  <div class="capacity-grid">
    <label v-for="field in fields" :key="field.key" class="field">
      {{ field.label }}
      <input type="number" :value="capacity[field.key]" :min="field.min" :max="ceiling?.[field.key] ?? field.max" required @input="update(field.key, $event)">
    </label>
    <label class="field">
      {{ t('inodes') }}
      <input type="number" min="1" :max="ceiling?.inode_limit ?? 2147483647" :required="ceiling?.inode_limit != null" :value="capacity.inode_limit ?? ''" :placeholder="t('unlimited')" @input="updateInodes">
    </label>
    <label class="field">
      {{ t('dedicatedIps') }}
      <input type="number" min="0" :max="totals ? 2147483647 : Math.min(ceiling?.dedicated_ips ?? 0, 1)" :value="capacity.dedicated_ips ?? 0" required @input="update('dedicated_ips', $event)">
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
