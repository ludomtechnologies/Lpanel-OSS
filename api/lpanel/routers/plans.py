from lpanel.services.plans import PlanTerms


class PublicPlanView(PlanTerms):
    description: str
    features: list[str]


class PublicPlanDetailView(PublicPlanView):
    signup_revision: str | None = None
