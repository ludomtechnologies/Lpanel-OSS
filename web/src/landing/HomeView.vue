<script setup lang="ts">
import { Translation } from 'vue-i18n'
import { t } from '../shared/i18n'

import { ArrowDown, ArrowRight, Check, ChevronDown, CodeXml, Database, Grid2x2, LayoutDashboard, LockKeyhole, ShieldCheck } from '@lucide/vue'
import { computed, onMounted } from 'vue'
import { RouterLink } from 'vue-router'

import ResourceState from '../shared/components/ResourceState.vue'
import { useResource } from '../shared/resource'
import { useLandingApi, type PublicPlan } from './api'
import HeroArt from './HeroArt.vue'
import { planLimits, priceAmount, pricePeriod } from './plan-display'
import PlanSummary from './PlanSummary.vue'
import { useLandingSite } from './site'

const icons = { shield: ShieldCheck, code: CodeXml, apps: Grid2x2, database: Database, lock: LockKeyhole, layout: LayoutDashboard }
const { data: site } = useLandingSite()
const api = useLandingApi()
const { data: plans, pending, error, refresh } = useResource(
  (signal) => site.value?.signups_open ? api.plans(signal) : Promise.resolve([]),
  () => t('couldNotLoadHostingPlans'),
)
const startingPrices = computed(() => {
  const byCurrency = new Map<string, PublicPlan>()
  for (const plan of plans.value ?? []) {
    const lowest = byCurrency.get(plan.currency)
    if (!lowest || plan.price_cents < lowest.price_cents) byCurrency.set(plan.currency, plan)
  }
  return [...byCurrency.values()]
})

onMounted(() => {
  // Handle a direct link before the asynchronously loaded sections existed.
  const id = globalThis.location?.hash.slice(1)
  if (id) globalThis.document.getElementById(id)?.scrollIntoView()
})
</script>

<template>
  <template v-if="site">
    <section class="hero" aria-labelledby="hero-heading">
      <div class="landing-width hero-inner">
        <div class="hero-copy">
          <p class="hero-category">{{ t('webHosting') }}</p>
          <h1 id="hero-heading">{{ site.hero_headline }}</h1>
          <p class="hero-description">{{ site.hero_subheadline }}</p>
          <div v-if="startingPrices.length" class="hero-prices">
            <Translation v-for="plan in startingPrices" :key="plan.currency" scope="global" tag="p" keypath="startingPlanPrice" class="hero-price">
              <template #price><strong>{{ plan.currency }} {{ priceAmount(plan) }}</strong></template>
              <template #period>{{ pricePeriod(plan) }}</template>
            </Translation>
          </div>
          <div class="hero-actions">
            <a v-if="site.signups_open" class="landing-cta primary" href="#pricing">{{ t('explorePlans') }} <ArrowRight :size="18" aria-hidden="true" /></a>
            <a v-else class="landing-cta primary" href="#pricing">{{ t('signupAvailability') }} <ArrowRight :size="18" aria-hidden="true" /></a>
            <a v-if="site.features.length" class="landing-cta secondary" href="#features">{{ t('seeWhatsIncluded') }} <ArrowDown :size="16" aria-hidden="true" /></a>
          </div>
          <ul class="hero-trust" :aria-label="t('hostingBenefits')">
            <li><Check :size="16" aria-hidden="true" /> {{ t('freeSsl') }}</li>
            <li><Check :size="16" aria-hidden="true" /> {{ t('oneClickApps') }}</li>
            <li><Check :size="16" aria-hidden="true" /> {{ t('isolatedAccounts') }}</li>
          </ul>
        </div>
        <HeroArt />
      </div>
    </section>

    <section id="pricing" class="landing-width storefront-section" aria-labelledby="pricing-heading">
      <div class="storefront-heading pricing-heading">
        <div>
          <h2 id="pricing-heading">{{ t('findYourHostingPlan') }}</h2>
          <p v-if="site.signups_open">{{ t('compareWhatsIncludedAndChooseTheRoomYouNeed') }}</p>
        </div>
        <a v-if="site.signups_open && plans && plans.length > 1" class="storefront-link" href="#compare">{{ t('compareLimits') }} <ArrowDown :size="16" aria-hidden="true" /></a>
      </div>
      <div v-if="!site.signups_open" class="landing-card landing-notice">
        <h3>{{ t('comingSoon') }}</h3>
        <p>{{ t('signupsAreCurrentlyClosed') }}</p>
      </div>
      <ResourceState v-else :pending="pending" :error="error" @retry="refresh">
        <div v-if="plans?.length" class="plan-grid">
          <article
            v-for="plan in plans" :key="plan.slug" class="landing-card plan-card"
            :class="{ 'plan-featured': plan.slug === site.featured_plan_slug }"
          >
            <p v-if="plan.slug === site.featured_plan_slug" class="plan-badge">{{ t('mostPopular') }}</p>
            <h3>{{ plan.name }}</h3>
            <PlanSummary :plan="plan">
              <RouterLink
                class="landing-cta plan-cta"
                :class="plan.slug === site.featured_plan_slug ? 'primary' : 'secondary'"
                :to="{ name: 'signup', params: { slug: plan.slug } }"
              >{{ t('chooseName', { name: plan.name }) }} <ArrowRight :size="16" aria-hidden="true" /></RouterLink>
            </PlanSummary>
          </article>
        </div>
        <p v-else class="landing-card">{{ t('noHostingPlansAreAvailableRightNow') }}</p>
      </ResourceState>
    </section>

    <section v-if="site.features.length" id="features" class="feature-section" aria-labelledby="features-heading">
      <div class="landing-width storefront-section">
        <div class="storefront-heading">
          <h2 id="features-heading">{{ t('whatComesWithYourHosting') }}</h2>
        </div>
        <ul class="feature-grid">
          <li v-for="(feature, index) in site.features" :key="index" class="feature-card">
            <span class="feature-icon"><component :is="icons[feature.icon]" :size="22" aria-hidden="true" /></span>
            <h3>{{ feature.title }}</h3>
            <p>{{ feature.text }}</p>
          </li>
        </ul>
      </div>
    </section>

    <section v-if="site.signups_open && plans?.length" id="compare" class="landing-width storefront-section" aria-labelledby="compare-heading">
      <div class="storefront-heading">
        <h2 id="compare-heading">{{ t('comparePlanLimits') }}</h2>
      </div>
      <div class="comparison-scroll" role="region" aria-labelledby="compare-heading" tabindex="0">
        <table class="comparison">
          <thead>
            <tr>
              <th scope="col">{{ t('limits') }}</th>
              <th v-for="plan in plans" :key="plan.slug" scope="col">{{ plan.name }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="limit in planLimits" :key="limit.label">
              <th scope="row">{{ limit.label }}</th>
              <td v-for="plan in plans" :key="plan.slug">{{ limit.value(plan) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section v-if="site.faq.length" id="faq" class="landing-width storefront-section faq-section" aria-labelledby="faq-heading">
      <div class="storefront-heading">
        <h2 id="faq-heading">{{ t('frequentlyAskedQuestions') }}</h2>
      </div>
      <div class="faq-list">
        <details v-for="(item, index) in site.faq" :key="index" name="landing-faq">
          <summary>{{ item.question }} <ChevronDown :size="20" aria-hidden="true" /></summary>
          <p>{{ item.answer }}</p>
        </details>
      </div>
    </section>

    <section v-if="site.signups_open && plans?.length" class="landing-width final-section" aria-labelledby="final-heading">
      <div class="final-cta">
        <div>
          <h2 id="final-heading">{{ t('readyToGetYourSiteOnline') }}</h2>
          <p>{{ t('chooseAPlanAndRequestYourHostingAccount') }}</p>
        </div>
        <a class="landing-cta" href="#pricing">{{ t('chooseAPlan') }} <ArrowRight :size="18" aria-hidden="true" /></a>
      </div>
    </section>
  </template>
</template>
