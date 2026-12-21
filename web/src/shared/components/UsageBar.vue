<script setup lang="ts">
import { formatNumber } from '../format'
import { t } from '../i18n'
import { computed } from 'vue'

import UsageMeter from './UsageMeter.vue'

const props = defineProps<{ label: string; used: number; limit: number; unit?: string }>()
const detail = computed(() => t('youHaveUsedValueOfValue2Value3', { value: formatNumber(props.used, { maximumFractionDigits: 2 }), value2: formatNumber(props.limit, { maximumFractionDigits: 2 }), value3: props.unit ?? props.label.toLowerCase() }))
</script>

<template>
  <UsageMeter :label="label" :percent="limit > 0 ? used * 100 / limit : null" :detail="detail" />
</template>
