<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'

import PageHeader from '../../shared/components/PageHeader.vue'
import { settingsName, settingsSections } from '../settings-sections'

const route = useRoute()
const router = useRouter()
const section = computed(() => settingsSections.find(({ id }) => settingsName(id) === route.name) ?? settingsSections[0])

function select(event: globalThis.Event) {
  void router.push({ name: settingsName((event.target as globalThis.HTMLSelectElement).value) })
}
</script>

<template>
  <section>
    <PageHeader :title="section.label" :description="section.description" />
    <div class="settings-layout">
      <nav aria-label="Settings sections" class="settings-nav">
        <RouterLink v-for="item in settingsSections" :key="item.id" :to="{ name: settingsName(item.id) }">
          {{ item.label }}
        </RouterLink>
      </nav>
      <label class="field settings-select">Settings section
        <select :value="section.id" @change="select">
          <option v-for="item in settingsSections" :key="item.id" :value="item.id">{{ item.label }}</option>
        </select>
      </label>
      <div class="settings-content">
        <RouterView :key="section.id" />
      </div>
    </div>
  </section>
</template>
