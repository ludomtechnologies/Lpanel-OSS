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

const { data: site, error, refresh } = settings
const brand = computed(() => site.value?.brand_name.trim() || 'Lpanel Hosting')

onMounted(() => {
  watchEffect(() => {
    globalThis.document.title = `${route.meta.title} | ${brand.value}`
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
    <RouterView :key="route.path" />
  </main>
</template>
