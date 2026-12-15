import { Archive, Database, FolderOpen, Globe, Link2, Mail, PanelsTopLeft } from '@lucide/vue'

export const clientTasks = [
  { label: 'Create a website', help: 'Start with a website address.', icon: Globe, to: { name: 'new-website' } },
  { label: 'Install WordPress', help: 'Start a blog, shop, or business site.', icon: PanelsTopLeft, to: { name: 'new-website', query: { app: 'wordpress' } } },
  { label: 'Create an email address', help: 'Use your own domain for email.', icon: Mail, to: { name: 'new-email' } },
  { label: 'Back up my site', help: 'Save a copy of your files and databases.', icon: Archive, to: { name: 'backups' } },
  { label: 'Open file manager', help: 'Browse and upload website files.', icon: FolderOpen, to: { name: 'files' } },
  { label: 'Add a database', help: 'Set up storage for an app or website.', icon: Database, to: { name: 'databases', hash: '#add-database' } },
  { label: 'Connect my domain', help: 'Point an address you own to your site.', icon: Link2, to: { name: 'connect-domain' } },
] as const

export function clientChecklist(state: { site?: boolean; domain?: boolean; https?: boolean; email?: boolean; backup?: boolean }) {
  return [
    { label: 'Create your first website', done: state.site, to: clientTasks[0].to },
    { label: 'Point your first domain here', done: state.domain, to: clientTasks[6].to },
    { label: 'Turn on secure browsing (HTTPS)', done: state.https, to: { name: 'ssl' } },
    { label: 'Create your first email address', done: state.email, to: clientTasks[2].to },
    { label: 'Save your first backup', done: state.backup, to: clientTasks[3].to },
  ]
}
