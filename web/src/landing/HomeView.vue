<script setup lang="ts">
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
  'Could not load hosting plans.',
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
          <p class="hero-category">Web hosting</p>
          <h1 id="hero-heading">{{ site.hero_headline }}</h1>
          <p class="hero-description">{{ site.hero_subheadline }}</p>
          <div v-if="startingPrices.length" class="hero-prices">
            <p v-for="plan in startingPrices" :key="plan.currency" class="hero-price">
              From <strong>{{ plan.currency }} {{ priceAmount(plan) }}</strong> / {{ pricePeriod(plan) }}
            </p>
          </div>
          <div class="hero-actions">
            <a v-if="site.signups_open" class="landing-cta primary" href="#pricing">Explore plans <ArrowRight :size="18" aria-hidden="true" /></a>
            <a v-else class="landing-cta primary" href="#pricing">Signup availability <ArrowRight :size="18" aria-hidden="true" /></a>
            <a v-if="site.features.length" class="landing-cta secondary" href="#features">See what’s included <ArrowDown :size="16" aria-hidden="true" /></a>
          </div>
          <ul class="hero-trust" aria-label="Hosting benefits">
            <li><Check :size="16" aria-hidden="true" /> Free SSL</li>
            <li><Check :size="16" aria-hidden="true" /> One-click apps</li>
            <li><Check :size="16" aria-hidden="true" /> Isolated accounts</li>
          </ul>
        </div>
        <HeroArt />
      </div>
    </section>

    <section id="pricing" class="landing-width storefront-section" aria-labelledby="pricing-heading">
      <div class="storefront-heading pricing-heading">
        <div>
          <h2 id="pricing-heading">Find your hosting plan</h2>
          <p v-if="site.signups_open">Compare what’s included and choose the room you need for your sites.</p>
        </div>
        <a v-if="site.signups_open && plans && plans.length > 1" class="storefront-link" href="#compare">Compare limits <ArrowDown :size="16" aria-hidden="true" /></a>
      </div>
      <div v-if="!site.signups_open" class="landing-card landing-notice">
        <h3>Coming soon</h3>
        <p>Signups are currently closed.</p>
      </div>
      <ResourceState v-else :pending="pending" :error="error" @retry="refresh">
        <div v-if="plans?.length" class="plan-grid">
          <article
            v-for="plan in plans" :key="plan.slug" class="landing-card plan-card"
            :class="{ 'plan-featured': plan.slug === site.featured_plan_slug }"
          >
            <p v-if="plan.slug === site.featured_plan_slug" class="plan-badge">Most popular</p>
            <h3>{{ plan.name }}</h3>
            <PlanSummary :plan="plan">
              <RouterLink
                class="landing-cta plan-cta"
                :class="plan.slug === site.featured_plan_slug ? 'primary' : 'secondary'"
                :to="{ name: 'signup', params: { slug: plan.slug } }"
              >Choose {{ plan.name }} <ArrowRight :size="16" aria-hidden="true" /></RouterLink>
            </PlanSummary>
          </article>
        </div>
        <p v-else class="landing-card">No hosting plans are available right now.</p>
      </ResourceState>
    </section>

    <section v-if="site.features.length" id="features" class="feature-section" aria-labelledby="features-heading">
      <div class="landing-width storefront-section">
        <div class="storefront-heading">
          <h2 id="features-heading">What comes with your hosting</h2>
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
        <h2 id="compare-heading">Compare plan limits</h2>
      </div>
      <div class="comparison-scroll" role="region" aria-labelledby="compare-heading" tabindex="0">
        <table class="comparison">
          <thead>
            <tr>
              <th scope="col">Limits</th>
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
        <h2 id="faq-heading">Frequently asked questions</h2>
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
          <h2 id="final-heading">Ready to get your site online?</h2>
          <p>Choose a plan and request your hosting account.</p>
        </div>
        <a class="landing-cta" href="#pricing">Choose a plan <ArrowRight :size="18" aria-hidden="true" /></a>
      </div>
    </section>
  </template>
</template>
