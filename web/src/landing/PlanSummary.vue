<script setup lang="ts">
import type { PublicPlan } from './api'

defineProps<{ plan: PublicPlan }>()
</script>

<template>
  <p class="landing-price">
    <strong>{{ plan.currency }} {{ (plan.price_cents / 100).toFixed(2) }}</strong>
    / {{ plan.period === 'monthly' ? 'month' : 'year' }}
  </p>
  <p v-if="plan.description" class="landing-description">{{ plan.description }}</p>
  <dl class="landing-limits">
    <dt>Sites</dt><dd>{{ plan.max_sites }}</dd>
    <dt>Databases</dt><dd>{{ plan.max_databases }}</dd>
    <dt>Storage</dt><dd>{{ plan.disk_mb }} MB</dd>
    <dt>Bandwidth</dt><dd>{{ plan.bandwidth_gb }} GB</dd>
  </dl>
  <ul v-if="plan.features.length" class="landing-features">
    <li v-for="(feature, index) in plan.features" :key="index">{{ feature }}</li>
  </ul>
</template>
