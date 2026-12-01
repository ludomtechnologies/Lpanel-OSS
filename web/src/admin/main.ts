import { mountPanel } from '../shared/mountPanel'
import App from './App.vue'
import LoginView from './LoginView.vue'
import { adminRoutes } from './routes'

mountPanel(App, LoginView, 'admin', adminRoutes)
