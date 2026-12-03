<script setup lang="ts">
import { Check } from '@lucide/vue'

import type { PublicPlan } from './api'
import { planLimits, priceAmount, pricePeriod } from './plan-display'

defineProps<{ plan: PublicPlan }>()
</script>

<template>
  <p v-if="plan.description" class="landing-description">{{ plan.description }}</p>
  <p class="landing-price">
    <span class="landing-currency">{{ plan.currency }}</span> <strong>{{ priceAmount(plan) }}</strong>
    <span> / {{ pricePeriod(plan) }}</span>
  </p>
  <slot />
  <dl class="landing-limits">
    <template v-for="limit in planLimits" :key="limit.label">
      <dt>{{ limit.label }}</dt>
      <dd>{{ limit.value(plan) }}</dd>
    </template>
  </dl>
  <ul v-if="plan.features.length" class="landing-features">
    <li v-for="(feature, index) in plan.features" :key="index"><Check :size="16" aria-hidden="true" /> {{ feature }}</li>
  </ul>
</template>
