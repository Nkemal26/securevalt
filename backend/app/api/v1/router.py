from fastapi import APIRouter

from app.api.v1.admin import router as admin_router
from app.api.v1.auth import router as auth_router
from app.api.v1.backups import router as backups_router
from app.api.v1.devices import router as devices_router
from app.api.v1.files import router as files_router
from app.api.v1.health import router as health_router
from app.api.v1.keys import router as keys_router
from app.api.v1.organizations import router as organizations_router
from app.api.v1.security_ops import router as security_ops_router
from app.api.v1.sharing_reports import router as sharing_reports_router
from app.api.v1.storage import router as storage_router
from app.api.v1.users import router as users_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(auth_router)
api_router.include_router(users_router)
api_router.include_router(organizations_router)
api_router.include_router(keys_router)
api_router.include_router(storage_router)
api_router.include_router(files_router)
api_router.include_router(devices_router)
api_router.include_router(backups_router)
api_router.include_router(security_ops_router)
api_router.include_router(sharing_reports_router)
api_router.include_router(admin_router)
