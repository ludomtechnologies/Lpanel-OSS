import { createApp } from 'vue'
import { createWebHistory } from 'vue-router'

import { i18n } from '../shared/i18n'
import '../shared/theme.css'
import './landing.css'
import App from './App.vue'
import { createLandingApi, landingApiKey } from './api'
import { createLandingRouter } from './routes'

const router = createLandingRouter(createWebHistory())
const app = createApp(App)
app.provide(landingApiKey, createLandingApi()).use(i18n).use(router)
void router.isReady().then(() => app.mount('#app'))
