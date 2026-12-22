<script setup lang="ts">
import { t } from '../shared/i18n'

import { RouterLink } from 'vue-router'

import ResourceState from '../shared/components/ResourceState.vue'
import { useResource } from '../shared/resource'
import { useLandingApi } from './api'
import PlanSummary from './PlanSummary.vue'
import SignupForm from './SignupForm.vue'
import { useLandingSite } from './site'

const { slug, signup = false } = defineProps<{ slug: string; signup?: boolean }>()
const { data: site } = useLandingSite()
const api = useLandingApi()
const { data: plan, pending, error, refresh } = useResource((signal) => api.plan(slug, signal), () => t('couldNotLoadThisPlan'))
</script>

<template>
  <RouterLink class="landing-back" :to="{ name: 'home' }">{{ t('allHostingPlans') }}</RouterLink>
  <h1>{{ signup ? t('signUp') : plan?.name ?? t('planDetails') }}</h1>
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
            {{ t('signUpForName', { name: plan.name }) }}
          </RouterLink>
          <p v-else-if="site">{{ t('signupsAreCurrentlyClosed') }}</p>
        </template>
      </section>
      <template v-if="signup">
        <SignupForm
          v-if="site?.csrf_token && plan.signup_revision"
          :slug="plan.slug"
          :plan-revision="plan.signup_revision"
          :csrf-token="site.csrf_token"
        />
        <p v-else role="status">{{ t('signupIsCurrentlyUnavailable') }}</p>
      </template>
    </div>
    <p v-else>{{ t('thisPlanIsNoLongerAvailable') }}</p>
  </ResourceState>
</template>
