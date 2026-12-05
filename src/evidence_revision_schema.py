"""Input contract for a durable revision of authorized flow summaries."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field, model_validator

from .evidence_queries import time_bound


VERSION = "netraids-evidence-revision-v1"
MAX_SEGMENTS = 64
MAX_REVISION_SEGMENTS = 512
MAX_SEGMENT_BYTES = 8 * 1024 * 1024
MAX_INPUT_BYTES = 256 * 1024 * 1024
MAX_FLOWS = 1_000_000
MAX_RESULT_BYTES = 1536 * 1024 * 1024
MAX_COVERAGE = 512
SourceId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Timestamp = Annotated[str, Field(max_length=30)]


def utc_nanoseconds(value):
    if not value.endswith("Z"):
        raise ValueError("Revision timestamps require an explicit UTC Z suffix.")
    return time_bound(value)


class Segment(BaseModel, extra="forbid"):
    source_id: SourceId
    sha256: Digest
    size: int = Field(strict=True, gt=0, le=MAX_SEGMENT_BYTES)


class Coverage(BaseModel, extra="forbid"):
    source_id: SourceId
    start: Timestamp
    end: Timestamp
    availability_time: Timestamp
    state: Literal["observed", "incomplete", "unknown"]


class RevisionInput(BaseModel, extra="forbid"):
    submission_id: UUID
    parent_job_id: UUID | None = None
    filename: str = Field(min_length=5, max_length=255)
    as_of: Timestamp
    segments: list[Segment] = Field(min_length=1, max_length=MAX_SEGMENTS)
    coverage: list[Coverage] = Field(default_factory=list, max_length=MAX_COVERAGE)

    @model_validator(mode="after")
    def validate_manifest(self):
        cutoff = utc_nanoseconds(self.as_of)
        if sum(segment.size for segment in self.segments) > MAX_INPUT_BYTES:
            raise ValueError("Revision segments exceed the combined input size limit.")
        if len({(segment.source_id, segment.sha256) for segment in self.segments}) != len(self.segments):
            raise ValueError("The revision repeats a source segment.")
        last_end = {}
        intervals = sorted(self.coverage, key=lambda row: (row.source_id, utc_nanoseconds(row.start)))
        for row in intervals:
            start, end = utc_nanoseconds(row.start), utc_nanoseconds(row.end)
            if start >= end or utc_nanoseconds(row.availability_time) > cutoff:
                raise ValueError("Invalid coverage interval or availability time.")
            if row.source_id in last_end and start < last_end[row.source_id]:
                raise ValueError("Coverage intervals overlap for a source.")
            last_end[row.source_id] = end
        return self
