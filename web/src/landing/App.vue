<script setup lang="ts">
import { ArrowUpRight, Moon, Sun } from '@lucide/vue'
import { computed, onMounted, provide, watchEffect } from 'vue'
import { RouterLink, RouterView, useRoute } from 'vue-router'

import BrandMark from '../shared/components/BrandMark.vue'
import { DEFAULT_BRAND_NAME } from '../shared/branding'
import { followLocale, t } from '../shared/i18n'
import { useTheme } from '../shared/preferences'
import { useResource } from '../shared/resource'
import { useLandingApi } from './api'
import { updateLandingHead } from './seo'
import { landingSiteKey } from './site'

const route = useRoute()
const settings = useResource(useLandingApi().site, () => t('couldNotLoadSiteSettings'))
provide(landingSiteKey, settings)

const { data: site, pending, error, refresh } = settings
followLocale(() => site.value?.default_locale)
const brand = computed(() => site.value?.brand_name.trim() || DEFAULT_BRAND_NAME)
const customBrandName = computed(() => brand.value.toUpperCase() !== DEFAULT_BRAND_NAME ? brand.value : undefined)
const home = computed(() => route.name === 'home')
const closed = computed(() => site.value?.signups_open === false && ['plan', 'signup'].includes(String(route.name)))
const contactHref = computed(() => {
  const email = site.value?.contact_email
  if (!email) return undefined
  const separator = email.lastIndexOf('@')
  return `mailto:${encodeURIComponent(email.slice(0, separator))}@${encodeURIComponent(email.slice(separator + 1))}`
})
const theme = useTheme()

function toggleTheme() {
  theme.value = globalThis.document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'
}

onMounted(() => {
  watchEffect(() => {
    if (!site.value) return
    const title = home.value ? site.value.hero_headline : closed.value ? t('comingSoon') : t(route.meta.titleKey ?? 'hostingPlans')
    updateLandingHead(site.value, t('landingDocumentTitle', { title, brand: brand.value }), home.value)
  })
})
</script>

<template>
  <a class="landing-skip" href="#main-content">{{ t('skipToContent') }}</a>
  <div v-if="site?.promo_text" class="promo-bar">{{ site.promo_text }}</div>
  <header class="landing-header">
    <nav class="landing-width landing-nav" :aria-label="t('main')">
      <RouterLink class="landing-brand" :to="{ name: 'home' }" :aria-label="customBrandName">
        <BrandMark :logo="site?.logo_url" :name="brand" />
        <span v-if="customBrandName">{{ customBrandName }}</span>
      </RouterLink>
      <div v-if="home && site" class="landing-nav-links">
        <a href="#pricing">{{ t('pricing') }}</a>
        <a v-if="site.features.length" href="#features">{{ t('features') }}</a>
        <a v-if="site.faq.length" href="#faq">{{ t('faq') }}</a>
      </div>
      <div class="landing-nav-actions">
        <a v-if="site?.panel_url" :href="site.panel_url">{{ t('logIn') }}</a>
        <a v-if="home && site?.signups_open" class="landing-cta primary nav-cta" href="#pricing">{{ t('seePlans') }} <ArrowUpRight :size="15" aria-hidden="true" /></a>
      </div>
    </nav>
  </header>
  <main id="main-content" :class="{ 'landing-width landing-main': !home || !site }" tabindex="-1">
    <div v-if="error" class="landing-site-error">
      <p class="error" role="alert">{{ error }}</p>
      <button type="button" @click="refresh">{{ t('retrySiteSettings') }}</button>
    </div>
    <p v-else-if="pending && !site" role="status">{{ t('loading') }}</p>
    <section v-else-if="closed" class="landing-card landing-notice">
      <h1>{{ t('comingSoon') }}</h1>
      <p>{{ t('signupsAreCurrentlyClosed') }}</p>
      <RouterLink :to="{ name: 'home' }">{{ t('backToHome') }}</RouterLink>
    </section>
    <RouterView v-else-if="site" :key="route.path" />
  </main>
  <footer v-if="site" class="landing-footer">
    <div class="landing-width footer-inner">
      <RouterLink class="landing-brand" :to="{ name: 'home' }" :aria-label="customBrandName">
        <BrandMark :logo="site.logo_url" :name="brand" />
        <span v-if="customBrandName">{{ customBrandName }}</span>
      </RouterLink>
      <div class="footer-links">
        <a v-if="site.contact_email" :href="contactHref">{{ site.contact_email }}</a>
        <a v-if="site.terms_url" :href="site.terms_url">{{ t('terms') }}</a>
        <a v-if="site.privacy_url" :href="site.privacy_url">{{ t('privacy') }}</a>
      </div>
      <button
        class="landing-theme" type="button"
        :aria-label="t('toggleColorTheme')" @click="toggleTheme"
      >
        <Sun class="theme-sun" :size="17" aria-hidden="true" />
        <Moon class="theme-moon" :size="17" aria-hidden="true" />
      </button>
    </div>
  </footer>
</template>
