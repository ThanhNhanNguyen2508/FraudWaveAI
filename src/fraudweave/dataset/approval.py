"""TV3 record-level approval for the dataset handoff (D-073(8), P3).

Format:
    {"dataset_version": "...", "approved_by": "...", "approved_at": "YYYY-MM-DD",
     "records": [{"record_id": "T34-0xx", "source_exception_accepted": false}]}

`approved_at` becomes `verified_at` on import; nothing else may set it. The empty legacy template
(`approved_record_ids: []`) is read as "nothing approved"; a non-empty legacy list is rejected
because it carries no approval date and no source exceptions.
"""

from datetime import date
from typing import Any

from pydantic import BaseModel, ConfigDict, StrictBool, StrictStr, model_validator

from fraudweave.dataset.handoff import APPROVAL_FILE, DatasetError, Handoff, parse_model, read_json


class ApprovedRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    record_id: StrictStr
    source_exception_accepted: StrictBool = False


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_version: StrictStr
    approved_by: StrictStr | None = None
    approved_at: date | None = None
    records: tuple[ApprovedRecord, ...] = ()
    notes: StrictStr | None = None  # free text for TV3 (how and where the approval was given)

    @model_validator(mode="after")
    def _complete_when_not_empty(self) -> "Approval":
        if self.records and (not self.approved_by or self.approved_at is None):
            raise ValueError("approved_by and approved_at are required when records are approved")
        if self.approved_at is not None and self.approved_at > date.today():
            raise ValueError("approved_at cannot be in the future")
        ids = [r.record_id for r in self.records]
        if len(ids) != len(set(ids)):
            raise ValueError("a record is approved twice")
        return self

    @property
    def record_ids(self) -> frozenset[str]:
        return frozenset(r.record_id for r in self.records)


def _from_legacy(data: dict[str, Any]) -> Approval:
    if data.get("approved_record_ids"):
        raise DatasetError(
            "legacy approval lists records without approved_at or source exceptions; "
            "use the records format"
        )
    return Approval(dataset_version=str(data.get("dataset_version", "")))


def parse_approval(data: Any) -> Approval:
    if isinstance(data, dict) and "approved_record_ids" in data:
        if "records" in data:
            raise DatasetError("approval mixes the legacy and the records format")
        return _from_legacy(data)
    return parse_model(Approval, data, "approval")


def load_approval(handoff: Handoff, path_data: Any | None = None) -> Approval:
    """Read the approval: `path_data` (already parsed JSON) or the handoff's own template."""
    data = path_data if path_data is not None else read_json(handoff.root, APPROVAL_FILE)
    approval = parse_approval(data)
    if approval.dataset_version != handoff.manifest.dataset_version:
        raise DatasetError("approval is for a different dataset version")
    return approval
