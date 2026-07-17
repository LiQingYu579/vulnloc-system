from app.rankers.base import RankerAvailability, RankerUnavailableError
from app.services.pa_srank_protocol import build_pa_srank_input, build_pa_srank_input_with_stats
from app.services.pipeline_loader import get_pa_srank_pipeline_status


UNAVAILABLE_REASON = "PA-SRank isolated runtime is unavailable"


class PipelineUnavailableError(RankerUnavailableError):
    pass


class PASRankAdapter:
    ranker_type = "pa-srank"
    version = "1.0.0"

    def availability(self) -> RankerAvailability:
        status = get_pa_srank_pipeline_status()
        return RankerAvailability(
            status["execution_enabled"],
            status.get("pipeline_version") or "not-available",
            status.get("unavailable_reason"),
        )

    def build_input(self, db, project, reference_pair, task_type):
        return build_pa_srank_input(db, project, reference_pair, task_type)

    def build_input_with_stats(self, db, project, reference_pair, task_type):
        return build_pa_srank_input_with_stats(db, project, reference_pair, task_type)

    def validate_input(self, db, project, reference_pair, task_type):
        return self.build_input_with_stats(db, project, reference_pair, task_type)

    def rank(self, *args, **kwargs):
        raise PipelineUnavailableError("Use pa_srank_service HTTP runtime adapter")
