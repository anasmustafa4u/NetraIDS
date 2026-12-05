"""Version and persist qualified-primary and research shadow assignments."""

from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock

from .model_lifecycle import LifecycleError
from .serving_bundle import ServingBundle


_POINTERS = ("active", "shadow", "previous_active", "can_rollback", "exposure_percent")
_ACTIONS = {"select_shadow", "clear_shadow", "stage", "advance", "promote", "rollback"}
_EXPOSURE = {"stage": (0, 10), "advance": (10, 50), "promote": (50, 0)}


@dataclass(frozen=True)
class ServingSnapshot:
    revision: int
    active: ServingBundle | None
    shadow: ServingBundle | None
    shadow_reference: dict | None
    shadow_error: str | None = None
    active_error: str | None = None
    exposure_percent: int = 0


class ServingRegistry:
    def __init__(self, state_path, catalog):
        self.catalog = catalog
        self.state_path = Path(state_path)
        self._lock = RLock()
        self._state = self._read()
        active_error = None
        try:
            active = self._restore(self._state["active"], require_qualified=True)
        except LifecycleError as exc:
            active = None
            active_error = exc.detail
        shadow_error = None
        try:
            shadow = self._restore(self._state["shadow"], require_qualified=bool(self._state["exposure_percent"]))
        except LifecycleError as exc:
            shadow = None
            shadow_error = exc.detail
        self._snapshot = ServingSnapshot(
            self._state["revision"], active, shadow, self._state["shadow"], shadow_error, active_error,
            exposure_percent=self._state["exposure_percent"],
        )

    def _read(self):
        try:
            with self.state_path.open(encoding="utf-8") as source:
                state = json.load(source)
        except FileNotFoundError:
            return {"schema_version": 1, "revision": 0, "active": None, "shadow": None,
                    "previous_active": None, "can_rollback": False, "exposure_percent": 0, "history": []}
        state.setdefault("exposure_percent", 0)
        if (state["schema_version"] != 1 or type(state["revision"]) is not int
                or type(state["can_rollback"]) is not bool or not isinstance(state["history"], list)
                or len(state["history"]) != state["revision"]
                or type(state["exposure_percent"]) is not int
                or state["exposure_percent"] not in (0, 10, 50)
                or (state["exposure_percent"] and state["shadow"] is None)
                or any(not isinstance(state[key], dict) and state[key] is not None for key in _POINTERS[:3])):
            raise ValueError("Qualified detector registry state is invalid.")
        for revision, entry in enumerate(state["history"], 1):
            if entry["revision"] != revision or entry["action"] not in _ACTIONS:
                raise ValueError("Qualified detector registry history is invalid.")
        if state["history"] and {"exposure_percent": 0, **state["history"][-1]["after"]} != {
            key: state[key] for key in _POINTERS
        }:
            raise ValueError("Qualified detector registry pointers disagree with its history.")
        return state

    def _load(self, candidate_id):
        try:
            return self.catalog.load(candidate_id)
        except Exception as exc:
            raise LifecycleError(409, "The research serving bundle is missing, incompatible, or failed verification.") from exc

    def _require_qualified(self, candidate_id):
        qualification = self.catalog.qualification(candidate_id)
        if not qualification["eligible"]:
            raise LifecycleError(409, qualification["reason"])
        return qualification

    def _restore(self, reference, *, require_qualified=False):
        if reference is None:
            return None
        candidate_id = reference.get("candidate_id")
        if candidate_id not in self.catalog.candidate_ids:
            raise LifecycleError(409, "The recorded serving candidate is absent from the trusted catalog.")
        if require_qualified:
            self._require_qualified(candidate_id)
        model = self._load(candidate_id)
        if model.identity != reference:
            raise LifecycleError(409, "The installed serving bundle differs from the recorded detector.")
        return model

    def snapshot(self):
        with self._lock:
            return self._snapshot

    def describe(self, *, include_history=False):
        with self._lock:
            state = deepcopy({key: value for key, value in self._state.items() if include_history or key != "history"})
            if state["shadow"] is not None:
                candidate_id = state["shadow"].get("candidate_id")
                if candidate_id in self.catalog.candidate_ids:
                    state["shadow"] = {**state["shadow"], "qualification": self.catalog.qualification(candidate_id)}
            state["can_rollback"] = state["can_rollback"] or bool(state["exposure_percent"])
            state["candidates"] = [
                {**self.catalog.identity(candidate_id), "qualification": self.catalog.qualification(candidate_id)}
                for candidate_id in self.catalog.installed()
            ]
            state["qualification"] = self.catalog.qualification(self.catalog.selection["nominee"])
            state["error"] = self._snapshot.active_error or self._snapshot.shadow_error
            return state

    def _write(self, state):
        staged = None
        try:
            self.state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.state_path.parent,
                                    prefix=".netra-serving-", suffix=".tmp", delete=False) as output:
                staged = Path(output.name)
                json.dump(state, output, indent=2, ensure_ascii=False, allow_nan=False)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            staged.replace(self.state_path)
        except OSError as exc:
            raise LifecycleError(503, "The detector change could not be saved.") from exc
        finally:
            if staged is not None:
                with suppress(OSError):
                    staged.unlink(missing_ok=True)

    def _record(self, action, actor, reason, active, shadow, previous_active, can_rollback, *,
                exposure_percent=0, review=None, qualification=None):
        revision = self._state["revision"] + 1
        after = {
            "active": active.identity if active is not None else None,
            "shadow": shadow.identity if shadow is not None else None,
            "previous_active": previous_active,
            "can_rollback": can_rollback,
            "exposure_percent": exposure_percent,
        }
        entry = {
            "revision": revision, "action": action, "actor": actor, "reason": reason,
            "changed_at": datetime.now(timezone.utc).isoformat(),
            "before": {key: self._state[key] for key in _POINTERS}, "after": after,
        }
        if review is not None:
            entry.update(review=deepcopy(review), qualification=deepcopy(qualification))
        state = {**self._state, **after, "revision": revision, "history": [*self._state["history"], entry]}
        self._write(state)
        self._snapshot = ServingSnapshot(revision, active, shadow, after["shadow"], exposure_percent=exposure_percent)
        self._state = state
        return self.describe(include_history=True)

    def _advance(self, action, actor, reason, active, review):
        shadow_reference = self._state["shadow"]
        if shadow_reference is None:
            raise LifecycleError(409, "Select a research shadow candidate before rollout.")
        qualification = self._require_qualified(shadow_reference["candidate_id"])
        required_exposure, next_exposure = _EXPOSURE[action]
        if self._state["exposure_percent"] != required_exposure:
            raise LifecycleError(409, "Complete the preceding rollout stage before applying this change.")
        if (review is None or review["serving_revision"] != self._state["revision"]
                or review["baseline"] != self._state["active"] or review["candidate"] != shadow_reference):
            raise LifecycleError(409, "Use a confirmed comparison case from the current serving revision.")
        candidate = self._restore(shadow_reference)
        if action == "promote":
            return self._record(action, actor, reason, candidate, None, self._state["active"], True,
                                review=review, qualification=qualification)
        return self._record(action, actor, reason, active, candidate, self._state["previous_active"],
                            self._state["can_rollback"], exposure_percent=next_exposure,
                            review=review, qualification=qualification)

    def change(self, action, actor, reason, expected_revision, *, candidate_id=None, review=None):
        with self._lock:
            if expected_revision != self._state["revision"]:
                raise LifecycleError(409, "Detector serving state changed. Refresh it before applying this decision.")
            actor, reason = actor.strip(), reason.strip()
            if not actor or not reason:
                raise LifecycleError(422, "Enter an operator name and a reason for the change.")
            if self._snapshot.active_error and action != "rollback":
                raise LifecycleError(409, "Restore the active bundle or roll back the primary before applying this change.")

            active = self._snapshot.active
            if action == "shadow":
                if self._state["exposure_percent"]:
                    raise LifecycleError(409, "Finish or roll back the staged release before changing shadow selection.")
                if active is not None and candidate_id == active.identity["candidate_id"]:
                    raise LifecycleError(409, "Choose a different research candidate for shadow scoring.")
                shadow = self._load(candidate_id) if candidate_id is not None else None
                shadow_identity = shadow.identity if shadow else None
                if shadow_identity == self._state["shadow"] and self._snapshot.shadow_error is None:
                    raise LifecycleError(409, "This shadow selection is already in effect.")
                return self._record("select_shadow" if shadow else "clear_shadow", actor, reason, active, shadow,
                                    self._state["previous_active"], self._state["can_rollback"])

            if action in _EXPOSURE:
                return self._advance(action, actor, reason, active, review)
            if action == "rollback":
                if self._state["exposure_percent"]:
                    next_active = self._restore(self._state["active"], require_qualified=True)
                    return self._record(action, actor, reason, next_active, None, self._state["previous_active"],
                                        self._state["can_rollback"])
                if not self._state["can_rollback"]:
                    raise LifecycleError(409, "There is no prior serving detector to restore.")
                next_active = self._restore(self._state["previous_active"], require_qualified=True)
                return self._record(action, actor, reason, next_active, None, None, False)
            raise ValueError(f"Unknown serving action {action!r}.")
