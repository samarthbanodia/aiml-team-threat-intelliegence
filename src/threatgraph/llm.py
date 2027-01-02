"""Talk to a local Ollama server through its OpenAI-compatible endpoint."""

import logging
import re
import uuid
from dataclasses import dataclass
from typing import TypeVar

from openai import APIConnectionError, NotFoundError, OpenAI
from pydantic import BaseModel, ValidationError

from .config import Settings

log = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)


class LLMError(RuntimeError):
    """The model could not be reached or did not give a usable answer."""


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    calls: int = 0


class LLM:
    def __init__(self, settings: Settings):
        self.model = settings.llm_model
        self.embed_model = settings.embed_model
        self.temperature = settings.llm_temperature
        self.options = (
            {"reasoning_effort": settings.llm_reasoning} if settings.llm_reasoning else {}
        )
        self.usage = Usage()
        # Ollama ignores the key, but the client insists on one.
        self.client = OpenAI(
            base_url=settings.ollama_base_url, api_key="ollama", timeout=settings.llm_timeout
        )

    def _call(self, function, model: str, **arguments):
        try:
            return function(model=model, **arguments)
        except APIConnectionError as error:
            raise LLMError(
                f"Cannot reach Ollama at {self.client.base_url}. Is `ollama serve` running?"
            ) from error
        except NotFoundError as error:
            raise LLMError(f"Model not found. Run `ollama pull {model}`.") from error

    def _complete(self, messages: list[dict], max_tokens: int, **extra) -> tuple[str, bool]:
        response = self._call(
            self.client.chat.completions.create,
            self.model,
            messages=messages,
            temperature=self.temperature,
            max_tokens=max_tokens,
            **self.options,
            **extra,
        )
        if response.usage:
            self.usage.prompt_tokens += response.usage.prompt_tokens
            self.usage.completion_tokens += response.usage.completion_tokens
        self.usage.calls += 1
        choice = response.choices[0]
        text = re.sub(r"<think>.*?</think>", "", choice.message.content or "", flags=re.DOTALL)
        return text.strip(), choice.finish_reason == "length"

    def chat(self, prompt: str, max_tokens: int = 1500) -> str:
        return self._complete([{"role": "user", "content": prompt}], max_tokens)[0]

    def structured(
        self, prompt: str, shape: type[T], max_tokens: int = 3000, retries: int = 2
    ) -> T:
        """Ask for JSON in the given shape. An invalid answer is sent back to be repaired."""
        schema = {"name": shape.__name__, "schema": shape.model_json_schema()}
        messages = [{"role": "user", "content": prompt}]
        problem = ""
        for attempt in range(retries + 1):
            text, cut_off = self._complete(
                messages,
                max_tokens,
                response_format={"type": "json_schema", "json_schema": schema},
            )
            try:
                return shape.model_validate_json(_json_part(text))
            except ValidationError as error:
                problem = "the answer was cut off" if cut_off else str(error)[:500]
                log.debug("Attempt %d gave invalid JSON: %s", attempt + 1, problem)
            advice = "List only the most important items." if cut_off else "Return only valid JSON."
            messages = [
                {"role": "user", "content": prompt},
                # A long broken answer would push the prompt out of a small context window.
                {"role": "assistant", "content": text[:1500]},
                {"role": "user", "content": f"That was not valid: {problem}\n{advice}"},
            ]
        raise LLMError(f"No valid JSON after {retries + 1} attempts: {problem}")

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors = []
        for start in range(0, len(texts), 64):
            batch = texts[start : start + 64]
            response = self._call(self.client.embeddings.create, self.embed_model, input=batch)
            vectors += [item.embedding for item in response.data]
        return vectors

    def models(self) -> list[str]:
        try:
            return [m.id for m in self.client.models.list()]
        except APIConnectionError as error:
            raise LLMError(
                f"Cannot reach Ollama at {self.client.base_url}. Is `ollama serve` running?"
            ) from error

    def context_is_cut(self, words: int) -> bool:
        """Send `words` short words and see whether Ollama read all of them.

        Ollama drops the start of a prompt that is longer than its context window, without an error.
        """
        # The random start keeps Ollama from reusing (and not counting) an earlier prompt.
        prompt = uuid.uuid4().hex + " word" * words
        before = self.usage.prompt_tokens
        self._complete([{"role": "user", "content": prompt}], max_tokens=1)
        return self.usage.prompt_tokens - before < words


def _json_part(text: str) -> str:
    """Drop anything around the JSON object, such as Markdown fences."""
    start, end = text.find("{"), text.rfind("}")
    return text[start : end + 1] if 0 <= start < end else text
