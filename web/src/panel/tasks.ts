import { t } from '../shared/i18n'

import { Archive, Database, FolderOpen, Globe, Link2, Mail, PanelsTopLeft } from '@lucide/vue'

export const clientTasks = [
  { get label() { return t('createAWebsite') }, get help() { return t('startWithAWebsiteAddress') }, icon: Globe, to: { name: 'new-website' } },
  { get label() { return t('installWordpress') }, get help() { return t('startABlogShopOrBusinessSite') }, icon: PanelsTopLeft, to: { name: 'new-website', query: { app: 'wordpress' } } },
  { get label() { return t('createAnEmailAddress') }, get help() { return t('useYourOwnDomainForEmail') }, icon: Mail, to: { name: 'new-email' } },
  { get label() { return t('backUpMySite') }, get help() { return t('saveACopyOfYourFilesAnd') }, icon: Archive, to: { name: 'backups' } },
  { get label() { return t('openFileManager') }, get help() { return t('browseAndUploadWebsiteFiles') }, icon: FolderOpen, to: { name: 'files' } },
  { get label() { return t('addADatabase') }, get help() { return t('setUpStorageForAnAppOr') }, icon: Database, to: { name: 'databases', hash: '#add-database' } },
  { get label() { return t('connectMyDomain') }, get help() { return t('pointAnAddressYouOwnToYour') }, icon: Link2, to: { name: 'connect-domain' } },
] as const

export function clientChecklist(state: { site?: boolean; domain?: boolean; https?: boolean; email?: boolean; backup?: boolean }) {
  return [
    { label: t('createYourFirstWebsite'), done: state.site, to: clientTasks[0].to },
    { label: t('pointYourFirstDomainHere'), done: state.domain, to: clientTasks[6].to },
    { label: t('turnOnSecureBrowsingHttps'), done: state.https, to: { name: 'ssl' } },
    { label: t('createYourFirstEmailAddress'), done: state.email, to: clientTasks[2].to },
    { label: t('saveYourFirstBackup'), done: state.backup, to: clientTasks[3].to },
  ]
}
