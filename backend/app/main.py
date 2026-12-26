import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .database import Database
from .timeline_repository import clear_external_adjustments
from .routers.cases import router as cases_router
from .routers.timeline import router as timeline_router
from .routers.module3 import router as module3_router


BACKEND_DIR = Path(__file__).resolve().parents[1]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    data_dir = Path(os.environ.get("FORENSICS_DATA_DIR", BACKEND_DIR)).expanduser().resolve()
    app.state.storage_root = data_dir / "storage"
    app.state.storage_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    app.state.database = Database(data_dir / "forensics.db")
    app.state.database.initialize()
    with app.state.database.write() as connection:
        clear_external_adjustments(connection)
    yield


app = FastAPI(
    title="HackDefend",
    version="0.3.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_methods=["GET", "POST"],
    allow_headers=["X-Actor"],
)
app.include_router(cases_router)
app.include_router(timeline_router)
app.include_router(module3_router)
