import { mountPanel } from '../shared/mountPanel'
import App from './App.vue'
import LoginView from './LoginView.vue'
import { clientPanelRoutes } from './routes'

mountPanel(App, LoginView, 'client', clientPanelRoutes)
