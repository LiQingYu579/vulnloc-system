import json
import logging
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException

from schemas import Metadata, RankRequest, RankResult


BUNDLE_ROOT = Path("/bundle")
logger = logging.getLogger("pasrank-runtime")
app = FastAPI(title="PA-SRank Runtime", version="1.0.0", docs_url=None, redoc_url=None)
state: Dict[str, Any] = {"ready": False, "error": None, "ranker": None, "metadata": None}


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def initialize_runtime(bundle_root: Path = BUNDLE_ROOT) -> None:
    state.update(ready=False, error=None, ranker=None, metadata=None)
    try:
        manifest = _load_json(bundle_root / "manifest.json")
        from pasrank.ranking_engine import PASRank

        ranker = PASRank(bundle_root=bundle_root)
        smoke_input = _load_json(bundle_root / "smoke_test" / "input.json")
        expected = _load_json(bundle_root / "smoke_test" / "expected_output.json")
        first = ranker.rank(**smoke_input)
        second = ranker.rank(**smoke_input)
        if first != second or first != expected:
            raise RuntimeError("frozen PA-SRank smoke self-test failed")
        metadata = Metadata(
            name=manifest["name"],
            display_name="PA-SRank MegaVul",
            version=manifest["version"],
            profile=manifest["profile"],
            status="ready",
            runtime="Python 3.8 isolated container",
            score_semantics=manifest["score_semantics"],
            supported_tasks=manifest["supported_tasks"],
            input_protocol=manifest["input_protocol"],
            output_protocol=manifest["output_protocol"],
            smoke_test_passed=True,
        )
        state.update(ready=True, ranker=ranker, metadata=metadata)
        logger.info("PA-SRank runtime initialized: version=%s profile=%s", metadata.version, metadata.profile)
    except Exception as exc:
        state["error"] = type(exc).__name__
        logger.error("PA-SRank runtime initialization failed: %s", type(exc).__name__)


@app.on_event("startup")
def startup() -> None:
    initialize_runtime()


@app.get("/health/live")
def live():
    return {"status": "live"}


@app.get("/health/ready")
def ready():
    if not state["ready"]:
        raise HTTPException(status_code=503, detail="PA-SRank runtime is not ready")
    return {"status": state["metadata"].status, "smoke_test_passed": state["metadata"].smoke_test_passed}


@app.get("/metadata", response_model=Metadata)
def metadata():
    if not state["ready"]:
        raise HTTPException(status_code=503, detail="PA-SRank runtime is not ready")
    return state["metadata"]


@app.post("/rank", response_model=List[RankResult])
def rank(request: RankRequest):
    if not state["ready"]:
        raise HTTPException(status_code=503, detail="PA-SRank runtime is not ready")
    try:
        candidates = [candidate.dict(exclude_none=True) for candidate in request.candidates]
        output = state["ranker"].rank(
            fd_code=request.fd_code,
            fp_code=request.fp_code,
            candidates=candidates,
            task_type=request.task_type,
            top_k=request.top_k,
        )
        return [RankResult(**row) for row in output]
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except Exception:
        logger.exception("PA-SRank ranking failed without logging source content")
        raise HTTPException(status_code=500, detail="PA-SRank ranking failed") from None
