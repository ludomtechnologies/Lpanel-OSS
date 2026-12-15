import { createRouter, type RouterHistory } from 'vue-router'

import HomeView from './HomeView.vue'
import NoticeView from './NoticeView.vue'
import PlanView from './PlanView.vue'

export function createLandingRouter(history: RouterHistory) {
  return createRouter({
    history,
    scrollBehavior: (_to, _from, saved) => saved ?? { top: 0 },
    routes: [
      { path: '/', name: 'home', component: HomeView, meta: { title: 'Hosting plans' } },
      { path: '/plans/:slug', name: 'plan', component: PlanView, props: true, meta: { title: 'Plan details' } },
      {
        path: '/signup/:slug', name: 'signup', component: PlanView, meta: { title: 'Sign up' },
        props: (route) => ({ slug: route.params.slug, signup: true }),
      },
      {
        path: '/check-email', name: 'check-email', component: NoticeView, meta: { title: 'Check your email' },
        props: {
          title: 'Check your email',
          message: 'Follow the link in your verification email to confirm your hosting order. If you’re new to LUDOM PANEL, you’ll also set your password.',
          signupRecovery: true,
        },
      },
      {
        path: '/:pathMatch(.*)*', component: NoticeView, meta: { title: 'Page not found' },
        props: { title: 'Page not found' },
      },
    ],
  })
}
