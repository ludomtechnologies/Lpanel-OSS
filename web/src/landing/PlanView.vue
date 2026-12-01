<script setup lang="ts">
import { RouterLink } from 'vue-router'

import ResourceState from '../shared/components/ResourceState.vue'
import { useResource } from '../shared/resource'
import { useLandingApi } from './api'
import PlanSummary from './PlanSummary.vue'
import SignupForm from './SignupForm.vue'
import { useLandingSite } from './site'

const { slug, signup = false } = defineProps<{ slug: string; signup?: boolean }>()
const { data: site, pending: loadingSite } = useLandingSite()
const api = useLandingApi()
const { data: plan, pending, error, refresh } = useResource((signal) => api.plan(slug, signal), 'Could not load this plan.')
</script>

<template>
  <RouterLink class="landing-back" :to="{ name: 'home' }">All hosting plans</RouterLink>
  <h1>{{ signup ? 'Sign up' : plan?.name ?? 'Plan details' }}</h1>
  <ResourceState :pending="pending" :error="error" @retry="refresh">
    <div v-if="plan" class="landing-detail">
      <section class="landing-card">
        <h2 v-if="signup">{{ plan.name }}</h2>
        <PlanSummary :plan="plan" />
        <template v-if="!signup">
          <RouterLink
            v-if="site?.signups_open"
            class="landing-cta primary"
            :to="{ name: 'signup', params: { slug: plan.slug } }"
          >
            Sign up for {{ plan.name }}
          </RouterLink>
          <p v-else-if="site">Signups are currently closed.</p>
        </template>
      </section>
      <template v-if="signup">
        <p v-if="loadingSite" role="status">Loading signup settings…</p>
        <SignupForm
          v-else-if="site?.signups_open && site.csrf_token && plan.signup_revision"
          :slug="plan.slug"
          :plan-revision="plan.signup_revision"
          :csrf-token="site.csrf_token"
        />
        <p v-else-if="site && !site.signups_open">Signups are currently closed.</p>
        <p v-else role="status">Signup is currently unavailable.</p>
      </template>
    </div>
    <p v-else>This plan is no longer available.</p>
  </ResourceState>
</template>
