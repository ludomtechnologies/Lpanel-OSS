<template>
  <div class="resource-state skeleton-state" role="status">
    <span class="sr-only">Loading…</span>
    <span v-for="index in 3" :key="index" class="skeleton-line" aria-hidden="true" />
  </div>
</template>
