<script setup lang="ts">
import { RouterLink } from 'vue-router'

import PanelShell from '../shared/components/PanelShell.vue'
import { adminRoutes } from './routes'
import './styles.css'
</script>

<template>
  <div class="admin">
    <PanelShell title="Lpanel Admin">
      <template #navigation>
        <RouterLink v-for="{ name, meta } in adminRoutes" :key="name" :to="{ name }">
          {{ meta.label }}
        </RouterLink>
      </template>
    </PanelShell>
  </div>
</template>
