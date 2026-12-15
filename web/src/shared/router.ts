import type { Component } from 'vue'
import { createRouter, type RouteRecordRaw, type Router, type RouterHistory } from 'vue-router'

import type { PanelApi } from './api/panel'
import JobProgress from './components/JobProgress.vue'
import PanelHome from './components/PanelHome.vue'
import type { useSessionStore } from './session'

export function createPanelRouter(
  history: RouterHistory,
  login: Component,
  api: PanelApi,
  session: ReturnType<typeof useSessionStore>,
  sections: RouteRecordRaw[] = [{ path: '/', name: 'home', component: PanelHome }],
  jobView: Component = JobProgress,
) {
  const router = createRouter({
    history,
    scrollBehavior(to, from, savedPosition) {
      if (savedPosition) return savedPosition
      const anchor = to.hash && globalThis.document?.getElementById?.(to.hash.slice(1))
      if (anchor) return { el: anchor }
      if (to.path !== from.path) return { top: 0 }
    },
    routes: [
      ...sections,
      { path: '/login', name: 'login', component: login },
      {
        path: '/jobs/:id(\\d+)',
        name: 'job',
        component: jobView,
        props: (route) => ({ jobId: String(route.params.id), loadJob: api.job }),
      },
      { path: '/:pathMatch(.*)*', redirect: { name: 'home' } },
    ],
  })

  router.beforeEach(async (to) => {
    if (to.name === 'login' || to.meta.public === true) return true
    if (!await session.restore(api)) return { name: 'login', query: { next: to.fullPath }, replace: true }
    if (session.user?.role === 'reseller' && to.meta.reseller !== true) {
      return { name: 'reseller-clients', replace: true }
    }
    if (session.user?.role !== 'reseller' && to.meta.reseller === true) {
      return { name: 'home', replace: true }
    }
    return true
  })

  return router
}

export function loginDestination(router: Router, next: unknown) {
  if (typeof next === 'string' && /^\/(?![/\\])/.test(next)) {
    const { name, params, query, hash } = router.resolve(next)
    if (name && name !== 'login') return { name, params, query, hash }
  }
  return { name: 'home' }
}
