from pydantic import BaseModel, ConfigDict

from lpanel.services.plans import PlanPeriod


class PublicPlanView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    slug: str
    name: str
    description: str
    price_cents: int
    currency: str
    period: PlanPeriod
    disk_mb: int
    bandwidth_gb: int
    max_sites: int
    max_databases: int
    features: list[str]
