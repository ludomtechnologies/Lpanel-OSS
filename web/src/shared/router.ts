import type { Component } from 'vue'
import { createRouter, type RouteRecordRaw, type Router, type RouterHistory } from 'vue-router'

import { responseTwoFactorStep, type PanelApi, type TwoFactorStep } from './api/panel'
import JobProgress from './components/JobProgress.vue'
import PanelHome from './components/PanelHome.vue'
import type { useSessionStore } from './session'

export function isTwoFactorRoute(name: unknown) {
  return name === 'two-factor-verify' || name === 'two-factor-enroll'
}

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
      { path: '/two-factor/verify', name: 'two-factor-verify', component: () => import('./views/TwoFactorVerify.vue') },
      { path: '/two-factor/enroll', name: 'two-factor-enroll', component: () => import('./views/TwoFactorView.vue'), props: { forced: true } },
      {
        path: '/jobs/:id(\\d+)',
        name: 'job',
        component: jobView,
        props: (route) => ({ jobId: String(route.params.id), loadJob: api.job }),
      },
      { path: '/:pathMatch(.*)*', redirect: { name: 'home' } },
    ],
  })

  let sessionRestore: AbortController | undefined
  let redirectingStep: TwoFactorStep | undefined
  api.client.use({
    async onResponse({ request, response, schemaPath }) {
      const step = responseTwoFactorStep(response)
      if (!step || request.signal.aborted || redirectingStep) return
      // The navigation guard handles its own session check and preserves its requested destination.
      if (sessionRestore && (schemaPath === '/api/admin/me' || schemaPath === '/api/auth/me')) return
      const current = router.currentRoute.value
      const name = `two-factor-${step}`
      if (!current.name || current.name === name) return

      const next = current.name === 'login' || isTwoFactorRoute(current.name) ? current.query.next : current.fullPath
      redirectingStep = step
      sessionRestore?.abort()
      session.user = null
      session.twoFactorStep = step
      try {
        await router.replace({ name, query: { next } })
      } finally {
        redirectingStep = undefined
      }
    },
  })

  router.beforeEach(async (to) => {
    sessionRestore?.abort()
    if (to.name === 'login' || to.meta.public === true) return true
    if (redirectingStep && to.name === `two-factor-${redirectingStep}`) return true
    const challenge = isTwoFactorRoute(to.name)
    const check = new globalThis.AbortController()
    sessionRestore = check
    const authenticated = await session.restore(api, check.signal).finally(() => {
      if (sessionRestore === check) sessionRestore = undefined
    })
    if (check.signal.aborted) return false
    if (!authenticated) {
      const step = session.twoFactorStep
      const destination = step ? `two-factor-${step}` : 'login'
      if (to.name === destination) return true
      return { name: destination, query: { next: challenge ? to.query.next : to.fullPath }, replace: true }
    }
    if (challenge) return loginDestination(router, to.query.next)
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
    if (name && name !== 'login' && !isTwoFactorRoute(name)) {
      return { name, params, query, hash }
    }
  }
  return { name: 'home' }
}
