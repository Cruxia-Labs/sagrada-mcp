"""The Battery socket — the swappable PERCEPTION layer.

Cruxia owns the deterministic OPERATOR (the verb); the perception that TYPES each
change (assert / refine / revise) is a swappable, MEASURED component — a "battery".
This module is the plug-in socket:

  - LocalDeBertaBattery  (DEFAULT) — embedding (MiniLM) + NLI (DeBERTa-v3), ZERO
    remote calls. "We never see it": perception runs entirely on-device.
  - ByoLLMBattery                  — adds an LLM cascade for the ambiguous cases,
    using YOUR key (api_key= | SAGRADA_LLM_API_KEY | OPENAI_API_KEY). Bring your own.
  - Battery (ABC) + register_battery() — implement + register to plug in your own
    perceiver (the open invitation; the operator consumes whatever it emits).

Design stance: the operator is the device; the battery is swappable. We ship the
best LOCAL battery as the default and invite better ones (BYOK + the open
leaderboard). Determinism ≠ correctness: the battery's judgment is measured, not
guaranteed — the operator's execution of it is.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Dict, Optional, Tuple

DEFAULT_EMBEDDING = "all-MiniLM-L6-v2"
DEFAULT_NLI = "cross-encoder/nli-deberta-v3-base"
DEFAULT_LLM = "gpt-4o-mini"


class Battery(ABC):
    """A perception battery: classify a concept transition as assert/refine/revise/reinforce.

    Implement this (+ register_battery) to plug in your own perceiver. Your battery
    owns the (measured, non-deterministic) judgment of WHICH change it is; the
    operator owns the deterministic execution.
    """

    name: str = "battery"
    local: bool = True  # True = zero remote calls ("we never see it")

    @abstractmethod
    def classify(self, term: str, definition: str,
                 existing: Dict[str, Tuple[str, str]]):
        """Return a result with .label / .confidence / .method.

        `existing`: normalized_term -> (concept_id, current_definition).
        `.label` ∈ {assert, refine, revise, reinforce}.
        """
        ...


def _build_pipeline(enable_llm_cascade: bool, embedding_model: str, nli_model: str,
                    llm_model: str = DEFAULT_LLM):
    """Build a sagrada_classify pipeline (reused by both shipped batteries)."""
    from sagrada_classify.pipeline import ClassificationPipeline
    from sagrada_classify.config import PipelineConfig
    cfg = PipelineConfig(
        embedding_model=embedding_model,
        nli_model=nli_model,
        llm_model=llm_model,
        enable_llm_cascade=enable_llm_cascade,
    )
    return ClassificationPipeline(cfg)


class LocalDeBertaBattery(Battery):
    """DEFAULT. Embedding + NLI (DeBERTa) only — ZERO remote calls, perception stays local."""

    name = "local-deberta"
    local = True

    def __init__(self, embedding_model: str = DEFAULT_EMBEDDING, nli_model: str = DEFAULT_NLI):
        self._embedding_model = embedding_model
        self._nli_model = nli_model
        self._p = None

    @property
    def pipeline(self):
        if self._p is None:
            self._p = _build_pipeline(False, self._embedding_model, self._nli_model)
        return self._p

    def classify(self, term, definition, existing):
        return self.pipeline.classify(term, definition, existing)


class ByoLLMBattery(Battery):
    """Bring-your-own-LLM: embedding + NLI + an LLM cascade for ambiguous cases.

    NOT local. Needs a key (api_key= | SAGRADA_LLM_API_KEY | OPENAI_API_KEY) and an
    OpenAI-API-compatible endpoint/model. (Any-vendor routing is a follow-on.)
    """

    name = "byok-llm"
    local = False

    def __init__(self, llm_model: str = DEFAULT_LLM, api_key: Optional[str] = None,
                 embedding_model: str = DEFAULT_EMBEDDING, nli_model: str = DEFAULT_NLI):
        self._llm_model = llm_model
        self._embedding_model = embedding_model
        self._nli_model = nli_model
        key = api_key or os.environ.get("SAGRADA_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        if not key:
            raise ValueError(
                "ByoLLMBattery needs a key — pass api_key=, or set SAGRADA_LLM_API_KEY "
                "(or OPENAI_API_KEY). The local-deberta battery needs no key and is the default."
            )
        os.environ.setdefault("OPENAI_API_KEY", key)  # the cascade reads this
        self._p = None

    @property
    def pipeline(self):
        if self._p is None:
            self._p = _build_pipeline(True, self._embedding_model, self._nli_model, self._llm_model)
        return self._p

    def classify(self, term, definition, existing):
        return self.pipeline.classify(term, definition, existing)


_REGISTRY: Dict[str, type] = {
    "local-deberta": LocalDeBertaBattery,
    "byok-llm": ByoLLMBattery,
}


def register_battery(name: str, cls: type) -> None:
    """Plug in a 3rd-party battery: register_battery('my-battery', MyBattery)."""
    if not issubclass(cls, Battery):
        raise TypeError("a battery must subclass sagrada_tracker.battery.Battery")
    _REGISTRY[name] = cls


def available_batteries() -> list:
    return sorted(_REGISTRY)


def get_battery(battery: Optional[str] = None, *, llm_model: str = DEFAULT_LLM,
                api_key: Optional[str] = None, embedding_model: str = DEFAULT_EMBEDDING,
                nli_model: str = DEFAULT_NLI) -> Battery:
    """Factory. `battery`: 'local-deberta' (default, local) | 'byok-llm' | a registered name.

    Selection precedence: explicit arg > $SAGRADA_BATTERY > 'local-deberta'.
    """
    battery = battery or os.environ.get("SAGRADA_BATTERY") or "local-deberta"
    cls = _REGISTRY.get(battery)
    if cls is None:
        raise ValueError(f"unknown battery '{battery}'. Available: {available_batteries()}")
    if cls is LocalDeBertaBattery:
        return cls(embedding_model=embedding_model, nli_model=nli_model)
    if cls is ByoLLMBattery:
        return cls(llm_model=llm_model, api_key=api_key,
                   embedding_model=embedding_model, nli_model=nli_model)
    return cls()  # 3rd-party batteries: no-arg construct (read their own env/config)
