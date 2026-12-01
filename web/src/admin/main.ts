import { mountPanel } from '../shared/mountPanel'
import App from './App.vue'
import HomeView from './HomeView.vue'
import LoginView from './LoginView.vue'

mountPanel(App, LoginView, 'admin', HomeView)
