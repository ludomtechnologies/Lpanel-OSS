import type { AdminSchema } from '../api'

type SiteSettings = AdminSchema['AdminSiteSettingsView']

export function landingDraft(settings: SiteSettings) {
  return {
    promo_text: settings.promo_text,
    hero_headline: settings.hero_headline,
    hero_subheadline: settings.hero_subheadline,
    featured_plan_slug: settings.featured_plan_slug,
    features: settings.features.map((feature) => ({ ...feature })),
    faq: settings.faq.map((item) => ({ ...item })),
    contact_email: settings.contact_email,
    terms_url: settings.terms_url,
    privacy_url: settings.privacy_url,
  }
}

export type LandingDraft = Omit<ReturnType<typeof landingDraft>, 'features' | 'faq'> & {
  features: SiteSettings['features'] | null
  faq: SiteSettings['faq'] | null
}
