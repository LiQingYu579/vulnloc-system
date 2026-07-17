from app.rankers.base import RankerUnavailableError
from app.rankers.pa_srank import PASRankAdapter
from app.rankers.simple_risk import SimpleRiskRanker

_RANKERS = {
    "simple-risk": {"instance": SimpleRiskRanker(), "display_name": "SimpleRiskRanker", "available": True, "reason": None},
    "pa-srank": {"instance": PASRankAdapter(), "display_name": "PA-SRank Pipeline", "available": False, "reason": None},
}


def list_rankers() -> list[dict]:
    results=[]
    for name,data in _RANKERS.items():
        if name=="pa-srank":
            availability=data["instance"].availability()
            results.append({"ranker_type":name,"version":availability.version,"display_name":data["display_name"],
                "available":availability.available,"unavailable_reason":availability.unavailable_reason})
        else: results.append({"ranker_type":name,"version":data["instance"].version,"display_name":data["display_name"],
             "available":data["available"],"unavailable_reason":data["reason"]})
    return results


def get_ranker(ranker_type: str):
    data = _RANKERS.get(ranker_type)
    if ranker_type=="pa-srank" and data:
        availability=data["instance"].availability()
        if not availability.available: raise RankerUnavailableError(availability.unavailable_reason)
        return data["instance"]
    if not data or not data["available"]:
        raise RankerUnavailableError(data["reason"] if data else "未知 Ranker")
    return data["instance"]
