<script setup lang="ts">
import { RouterLink } from 'vue-router'

import ResourceState from '../shared/components/ResourceState.vue'
import { useResource } from '../shared/resource'
import { useLandingApi } from './api'
import PlanSummary from './PlanSummary.vue'
import { useLandingSite } from './site'

const { data: site } = useLandingSite()
const { data: plans, pending, error, refresh } = useResource(useLandingApi().plans, 'Could not load hosting plans.')
</script>

<template>
  <h1>Hosting plans</h1>
  <p v-if="site && !site.signups_open">Coming soon. Signups are currently closed.</p>
  <ResourceState :pending="pending" :error="error" @retry="refresh">
    <div v-if="plans?.length" class="landing-plans">
      <article v-for="plan in plans" :key="plan.slug" class="landing-card landing-plan">
        <h2>{{ plan.name }}</h2>
        <PlanSummary :plan="plan" />
        <RouterLink class="landing-plan-link" :to="{ name: 'plan', params: { slug: plan.slug } }">
          View {{ plan.name }} plan
        </RouterLink>
      </article>
    </div>
    <p v-else-if="!site || site.signups_open">No hosting plans are available right now.</p>
  </ResourceState>
</template>
