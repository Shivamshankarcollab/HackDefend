from uuid import UUID

from fastapi import APIRouter

from .. import module3_repository
from ..module3_models import (
    ApkAnalysis,
    ApkAnalysisReport,
    AttackStoryReport,
    AttributionReport,
    CarvingReport,
    RecoveredArtifact,
)
from ..services import apk_analyzer, attack_story, evidence_analysis
from .cases import ActorHeader, CaseDatabase, StorageRoot, require_case


router = APIRouter(prefix="/api/cases/{case_id}", tags=["Evidence Analysis"])


@router.post("/carve-deleted")
def carve_deleted(
    case_id: UUID, database: CaseDatabase, storage_root: StorageRoot, x_actor: ActorHeader = None
) -> CarvingReport:
    with database.connect() as connection:
        case = require_case(connection, case_id)
    return evidence_analysis.carve_case(
        database, storage_root, case_id, (x_actor or "").strip() or case.investigator_name
    )


@router.get("/recovered")
def recovered(case_id: UUID, database: CaseDatabase) -> list[RecoveredArtifact]:
    with database.connect() as connection:
        require_case(connection, case_id)
        return module3_repository.list_recovered(connection, case_id)


@router.post("/analyze-apks")
def analyze_apks(
    case_id: UUID, database: CaseDatabase, storage_root: StorageRoot, x_actor: ActorHeader = None
) -> ApkAnalysisReport:
    with database.connect() as connection:
        case = require_case(connection, case_id)
    return evidence_analysis.analyze_case_apks(
        database, storage_root, case_id, (x_actor or "").strip() or case.investigator_name
    )


@router.get("/apks")
def apks(case_id: UUID, database: CaseDatabase) -> list[ApkAnalysis]:
    with database.connect() as connection:
        require_case(connection, case_id)
        return module3_repository.list_apks(connection, case_id)


@router.get("/apk-attribution")
def apk_attribution(case_id: UUID, database: CaseDatabase) -> AttributionReport:
    with database.connect() as connection:
        require_case(connection, case_id)
        return apk_analyzer.attribution(case_id, module3_repository.list_apks(connection, case_id))


@router.get("/attack-story")
def get_attack_story(case_id: UUID, database: CaseDatabase) -> AttackStoryReport:
    with database.connect() as connection:
        require_case(connection, case_id)
        return attack_story.build_story(connection, case_id)
