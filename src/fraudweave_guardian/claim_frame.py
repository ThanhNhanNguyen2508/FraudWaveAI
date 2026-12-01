"""B1: the ViSoBERT Claim Frame encoder (5 heads) and a thread-safe predictor around it.

One forward pass gives: entity spans (ORG, ROLE, PERSON, PROGRAM), who is speaking (`voice`),
what the reader is asked to do (`action`), pressure tactics (`pressure`) and the lure type
(`lure`). The model learns *roles* ("an org speaking to its customers"); facts such as official
domains or accounts are looked up in the registry (B3), never learned.

The architecture and BIO decoding are copied from the training bundle
(`code/train_claim_frame.py`, `code/claim_frame_data.py`) so a checkpoint trained there loads
here unchanged. torch/transformers are imported lazily: the rest of the package (and the tests)
work without the `model` extra.
"""

import json
import os
import re
import threading
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

WEIGHTS = "claim-frame.safetensors"
MULTILABEL_HEADS = ("action", "pressure")
MULTILABEL_THRESHOLD = 0.5
MODEL_DIR_ENV = "FW_GUARDIAN_MODEL_DIR"
THREADS_ENV = "FW_GUARDIAN_TORCH_THREADS"
DEFAULT_MODEL_DIR = Path(__file__).resolve().parents[2] / "models" / "visobert-v2"
# Public checkpoint on Hugging Face, pinned to one commit so every machine gets the same weights.
MODEL_REPO_ENV = "FW_GUARDIAN_MODEL_REPO"
MODEL_REVISION_ENV = "FW_GUARDIAN_MODEL_REVISION"
AUTO_DOWNLOAD_ENV = "FW_GUARDIAN_MODEL_DOWNLOAD"  # "0" disables the automatic download
DEFAULT_MODEL_REPO = "danny2507/visobert-claimframe-v2"
DEFAULT_MODEL_REVISION = "9beb46f82f5ec3bb63503d9c41d4e02b276c97fd"
_PARTS = re.compile(r"\w+(?:[̀-ͯ]+\w*)*|[^\w\s]")


@dataclass(frozen=True, slots=True)
class Span:
    start: int
    end: int
    type: str  # ORG | ROLE | PERSON | PROGRAM
    text: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class FramePrediction:
    """What the model read in one message. Holds message text in spans: never log it."""

    spans: tuple[Span, ...]
    voice: str
    voice_probs: dict[str, float]
    lure: str
    lure_probs: dict[str, float]
    action_probs: dict[str, float]  # every label, sigmoid
    pressure_probs: dict[str, float]
    truncated: bool = False

    @property
    def scam_probability(self) -> float:
        """1 - P(lure = none): how likely the message is a lure of any kind."""
        return max(0.0, min(1.0, 1.0 - self.lure_probs.get("none", 1.0)))

    def actions(self, threshold: float = MULTILABEL_THRESHOLD) -> frozenset[str]:
        return frozenset(k for k, v in self.action_probs.items() if v >= threshold)

    def pressures(self, threshold: float = MULTILABEL_THRESHOLD) -> frozenset[str]:
        return frozenset(k for k, v in self.pressure_probs.items() if v >= threshold)

    def spans_of(self, kind: str) -> tuple[Span, ...]:
        return tuple(s for s in self.spans if s.type == kind)


class ClaimFramePredictor(Protocol):
    model_version: str

    def predict(self, text: str) -> FramePrediction: ...


class ModelUnavailableError(RuntimeError):
    """The checkpoint is missing or cannot be loaded (API: 503 engine_unavailable)."""


# --- BIO helpers (verbatim logic from claim_frame_data.py) ---------------------------------


def word_units(
    text: str, offsets: list[tuple[int, int]], input_ids: list[int], space_id: int | None
) -> list[tuple[int, int, int]]:
    """Return (first token position, start, end) for fully visible text units."""
    parts = [m.span() for m in _PARTS.finditer(text)]
    ends = [end for _, end in parts]
    tokens_by_part: dict[int, list[int]] = {}
    for position, ((start, end), token_id) in enumerate(zip(offsets, input_ids, strict=False)):
        if start >= end or token_id == space_id:
            continue
        index = bisect_right(ends, start)
        if index == len(parts) or parts[index][0] >= end:
            continue
        if index not in tokens_by_part:
            tokens_by_part[index] = [position, start, end]
        else:
            coverage = tokens_by_part[index]
            coverage[1] = min(coverage[1], start)
            coverage[2] = max(coverage[2], end)
    units = []
    for index, (start, end) in enumerate(parts):
        coverage = tokens_by_part.get(index)
        if coverage is not None and coverage[1] <= start and coverage[2] >= end:
            units.append((coverage[0], start, end))
    return units


def decode_bio(labels: list[str], units: list[tuple[int, int, int]]) -> set[tuple[int, int, str]]:
    spans: set[tuple[int, int, str]] = set()
    open_span: tuple[int, int, str] | None = None
    for position, start, end in units:
        prefix, _, kind = labels[position].partition("-")
        if prefix == "I" and open_span is not None and open_span[2] == kind:
            open_span = (open_span[0], end, kind)
            continue
        if open_span is not None:
            spans.add(open_span)
        open_span = (start, end, kind) if prefix in ("B", "I") else None
    if open_span is not None:
        spans.add(open_span)
    return spans


# --- torch predictor -----------------------------------------------------------------------


def model_dir_from_env(environ: dict[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    raw = env.get(MODEL_DIR_ENV, "").strip()
    return Path(raw) if raw else DEFAULT_MODEL_DIR


def download_checkpoint(target: Path, environ: dict[str, str] | None = None) -> Path:
    """Download the pinned checkpoint from Hugging Face into `target` (about 390 MB)."""
    env = os.environ if environ is None else environ
    try:
        from huggingface_hub import snapshot_download
    except ImportError as error:
        raise ModelUnavailableError("huggingface_hub is not installed") from error
    try:
        snapshot_download(
            repo_id=env.get(MODEL_REPO_ENV, "").strip() or DEFAULT_MODEL_REPO,
            revision=env.get(MODEL_REVISION_ENV, "").strip() or DEFAULT_MODEL_REVISION,
            local_dir=target,
            allow_patterns=["*.safetensors", "*.json", "tokenizer/*", "encoder/*"],
        )
    except Exception as error:  # network, auth, missing revision: all mean "no model"
        raise ModelUnavailableError("Claim Frame checkpoint could not be downloaded") from error
    return target


class TorchClaimFramePredictor:
    """Loads the checkpoint once (lazily) and runs CPU/GPU inference under a lock."""

    def __init__(
        self, checkpoint: Path, device: str = "cpu", *, auto_download: bool | None = None
    ) -> None:
        if auto_download is None:
            auto_download = os.environ.get(AUTO_DOWNLOAD_ENV, "1").strip() != "0"
        self._checkpoint = Path(checkpoint)
        self._device_name = device
        self._lock = threading.Lock()
        self._loaded: dict[str, Any] | None = None
        if not (self._checkpoint / "labels.json").exists() and auto_download:
            download_checkpoint(self._checkpoint)
        meta = self._read_labels()
        self.model_version = f"visobert-claimframe-{self._checkpoint.name}"
        self._max_length = int(meta["max_length"])
        self._names: dict[str, list[str]] = meta["class_indexes"]

    def _read_labels(self) -> dict[str, Any]:
        try:
            return json.loads((self._checkpoint / "labels.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ModelUnavailableError("Claim Frame checkpoint not found") from error

    def load(self) -> None:
        """Load weights now (call at startup to keep the first request fast)."""
        with self._lock:
            self._ensure_loaded()

    def _ensure_loaded(self) -> dict[str, Any]:
        if self._loaded is not None:
            return self._loaded
        try:
            import torch
            from safetensors.torch import load_model
            from torch import nn
            from transformers import AutoConfig, AutoModel, AutoTokenizer
        except ImportError as error:  # the `model` extra is not installed
            raise ModelUnavailableError("model dependencies are not installed") from error

        threads = os.environ.get(THREADS_ENV, "").strip()
        if threads.isdigit() and int(threads) > 0:
            torch.set_num_threads(int(threads))

        names = self._names

        class ClaimFrame(nn.Module):  # same layout as train_claim_frame.ClaimFrame
            def __init__(self, encoder: Any) -> None:
                super().__init__()
                self.encoder = encoder
                hidden = encoder.config.hidden_size
                self.dropout = nn.Dropout(encoder.config.hidden_dropout_prob)
                self.heads = nn.ModuleDict(
                    {head: nn.Linear(hidden, len(labels)) for head, labels in names.items()}
                )

            def forward(self, input_ids: Any, attention_mask: Any) -> dict[str, Any]:
                hidden = self.encoder(
                    input_ids=input_ids, attention_mask=attention_mask
                ).last_hidden_state
                pooled = hidden[:, 0]
                logits = {h: self.heads[h](pooled) for h in self.heads if h != "ner"}
                logits["ner"] = self.heads["ner"](hidden)
                return logits

        try:
            tokenizer = AutoTokenizer.from_pretrained(
                self._checkpoint / "tokenizer", use_fast=True, local_files_only=True
            )
            config = AutoConfig.from_pretrained(self._checkpoint / "encoder", local_files_only=True)
            model = ClaimFrame(AutoModel.from_config(config, add_pooling_layer=False))
            load_model(model, self._checkpoint / WEIGHTS, device="cpu")
        except (OSError, ValueError, RuntimeError) as error:
            raise ModelUnavailableError("Claim Frame checkpoint could not be loaded") from error
        device = torch.device(self._device_name)
        model.to(device).eval()
        self._loaded = {
            "torch": torch,
            "tokenizer": tokenizer,
            "model": model,
            "device": device,
            "space_id": tokenizer.get_vocab().get("▁"),
        }
        return self._loaded

    def predict(self, text: str) -> FramePrediction:
        with self._lock:
            loaded = self._ensure_loaded()
            torch = loaded["torch"]
            tokenizer = loaded["tokenizer"]
            batch = tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=self._max_length,
                return_offsets_mapping=True,
            )
            offsets = [tuple(pair) for pair in batch.pop("offset_mapping")[0].tolist()]
            input_ids = batch["input_ids"][0].tolist()
            with torch.inference_mode():
                logits = loaded["model"](
                    input_ids=batch["input_ids"].to(loaded["device"]),
                    attention_mask=batch["attention_mask"].to(loaded["device"]),
                )
                ner_ids = logits["ner"][0].argmax(-1).tolist()
                voice = logits["voice"][0].float().softmax(-1).tolist()
                lure = logits["lure"][0].float().softmax(-1).tolist()
                action = logits["action"][0].float().sigmoid().tolist()
                pressure = logits["pressure"][0].float().sigmoid().tolist()

        names = self._names
        units = word_units(text, offsets, input_ids, loaded["space_id"])
        tags = [names["ner"][i] for i in ner_ids]
        spans = tuple(
            Span(start, end, kind, text[start:end])
            for start, end, kind in sorted(decode_bio(tags, units))
        )
        voice_probs = dict(zip(names["voice"], voice, strict=True))
        lure_probs = dict(zip(names["lure"], lure, strict=True))
        truncated = len(offsets) == self._max_length and max(e for _, e in offsets) < len(
            text.rstrip()
        )
        return FramePrediction(
            spans=spans,
            voice=max(voice_probs, key=voice_probs.__getitem__),
            voice_probs=voice_probs,
            lure=max(lure_probs, key=lure_probs.__getitem__),
            lure_probs=lure_probs,
            action_probs=dict(zip(names["action"], action, strict=True)),
            pressure_probs=dict(zip(names["pressure"], pressure, strict=True)),
            truncated=truncated,
        )
