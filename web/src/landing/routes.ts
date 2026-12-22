import type { MessageKey } from '../shared/i18n'

import { createRouter, type RouterHistory } from 'vue-router'

import HomeView from './HomeView.vue'
import NoticeView from './NoticeView.vue'
import PlanView from './PlanView.vue'

declare module 'vue-router' {
  interface RouteMeta {
    titleKey?: MessageKey
  }
}

export function createLandingRouter(history: RouterHistory) {
  return createRouter({
    history,
    scrollBehavior: (_to, _from, saved) => saved ?? { top: 0 },
    routes: [
      { path: '/', name: 'home', component: HomeView, meta: { titleKey: 'hostingPlans' } },
      { path: '/plans/:slug', name: 'plan', component: PlanView, props: true, meta: { titleKey: 'planDetails' } },
      {
        path: '/signup/:slug', name: 'signup', component: PlanView, meta: { titleKey: 'signUp' },
        props: (route) => ({ slug: route.params.slug, signup: true }),
      },
      {
        path: '/check-email', name: 'check-email', component: NoticeView, meta: { titleKey: 'checkYourEmail' },
        props: {
          titleKey: 'checkYourEmail',
          messageKey: 'followTheLinkInYourVerificationEmailToConfirm',
          signupRecovery: true,
        },
      },
      {
        path: '/:pathMatch(.*)*', component: NoticeView, meta: { titleKey: 'pageNotFound' },
        props: { titleKey: 'pageNotFound' },
      },
    ],
  })
}
