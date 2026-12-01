<script setup lang="ts">
import { computed, onMounted, provide, watchEffect } from 'vue'
import { RouterLink, RouterView, useRoute } from 'vue-router'

import { useResource } from '../shared/resource'
import { useLandingApi } from './api'
import { landingSiteKey } from './site'

const route = useRoute()
const api = useLandingApi()
const settings = useResource(api.site, 'Could not load site settings.')
provide(landingSiteKey, settings)

const { data: site, pending, error, refresh } = settings
const brand = computed(() => site.value?.brand_name.trim() || 'Lpanel Hosting')
const closed = computed(() => site.value?.signups_open === false && route.name !== 'check-email')

onMounted(() => {
  watchEffect(() => {
    const title = closed.value ? 'Coming soon' : route.meta.title
    globalThis.document.title = `${title} | ${brand.value}`
  })
})
</script>

<template>
  <header class="landing-header">
    <nav class="landing-width landing-nav" aria-label="Main">
      <RouterLink class="landing-brand" :to="{ name: 'home' }">
        <img v-if="site?.logo_url" :src="site.logo_url" alt="" width="40" height="40" referrerpolicy="no-referrer">
        {{ brand }}
      </RouterLink>
      <a v-if="site?.panel_url" :href="site.panel_url" referrerpolicy="no-referrer">Client login</a>
    </nav>
  </header>
  <main class="landing-width landing-main">
    <div v-if="error" class="landing-site-error">
      <p class="error" role="alert">{{ error }}</p>
      <button type="button" @click="refresh">Retry site settings</button>
    </div>
    <p v-else-if="pending && !site" role="status">Loading…</p>
    <section v-else-if="closed" class="landing-card landing-notice">
      <h1>Coming soon</h1>
      <p>Signups are currently closed.</p>
    </section>
    <RouterView v-else-if="site" :key="route.path" />
  </main>
</template>
