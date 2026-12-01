<script setup lang="ts">
import { RouterLink } from 'vue-router'

import PanelShell from '../shared/components/PanelShell.vue'
import { clientRoutes } from './routes'
import './styles.css'
</script>

<template>
  <div class="client-panel">
    <PanelShell title="Lpanel Client Panel">
      <template #navigation>
        <RouterLink v-for="{ name, meta } in clientRoutes" :key="name" :to="{ name }">
          {{ meta.label }}
        </RouterLink>
      </template>
    </PanelShell>
  </div>
</template>
