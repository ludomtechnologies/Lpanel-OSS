<script setup lang="ts">
import { computed } from 'vue'

import UsageMeter from './UsageMeter.vue'

const props = defineProps<{ label: string; used: number; limit: number; unit?: string }>()
const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
const detail = computed(() => `You have used ${number.format(props.used)} of ${number.format(props.limit)} ${props.unit ?? props.label.toLowerCase()}`)
</script>

<template>
  <UsageMeter :label="label" :percent="limit > 0 ? used * 100 / limit : null" :detail="detail" />
</template>
