from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import models  # noqa: F401 - registers SQLAlchemy metadata
from app.api.health import router as health_router
from app.api.functions import router as functions_router
from app.api.projects import router as projects_router
from app.api.scans import router as scans_router
from app.api.rankings import router as rankings_router
from app.api.reference_pairs import router as reference_pairs_router
from app.api.dashboard import router as dashboard_router
from app.api.audit_events import router as audit_events_router
from app.api.reports import router as reports_router
from app.api.workflow import router as workflow_router
from app.api.demo import router as demo_router
from app.api.system_info import router as system_info_router
from app.config import settings
from app.errors import install_exception_handlers
from app.observability import RequestContextMiddleware, configure_logging

configure_logging()
app = FastAPI(title=settings.app_name, version=settings.app_version)
app.add_middleware(RequestContextMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
install_exception_handlers(app)
app.include_router(health_router, prefix=settings.api_prefix)
app.include_router(projects_router, prefix=settings.api_prefix)
app.include_router(functions_router, prefix=settings.api_prefix)
app.include_router(scans_router, prefix=settings.api_prefix)
app.include_router(rankings_router, prefix=settings.api_prefix)
app.include_router(reference_pairs_router, prefix=settings.api_prefix)
app.include_router(dashboard_router, prefix=settings.api_prefix)
app.include_router(audit_events_router, prefix=settings.api_prefix)
app.include_router(reports_router, prefix=settings.api_prefix)
app.include_router(workflow_router, prefix=settings.api_prefix)
app.include_router(demo_router, prefix=settings.api_prefix)
app.include_router(system_info_router, prefix=settings.api_prefix)
