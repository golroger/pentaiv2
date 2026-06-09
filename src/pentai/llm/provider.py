"""Multi-provider chat-model factory (§4).

One-command provider switch: a provider name + model id resolve to a
langchain chat model with native tool calling. Provider packages are
lazy-imported (same idiom as the Docker SDK in the sandbox manager) so the
package imports cleanly when only some providers are installed.

The ReAct text fallback for local models without native tool calling (§4) is
deferred until the Ollama path actually needs it; every current provider tier
supports tool calling natively.
"""

from __future__ import annotations

from pentai.config import Settings


def build_chat_model(provider: str, model: str, settings: Settings):
    """Return a tool-calling chat model for ``provider``/``model``."""
    provider = provider.strip().lower()
    if provider == "gemini":
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except ImportError as exc:
            raise LLMUnavailable("gemini", "langchain-google-genai") from exc
        return ChatGoogleGenerativeAI(model=model, google_api_key=settings.google_api_key or None)
    if provider == "groq":
        try:
            from langchain_groq import ChatGroq
        except ImportError as exc:
            raise LLMUnavailable("groq", "langchain-groq") from exc
        return ChatGroq(model=model, api_key=settings.groq_api_key or None)
    if provider == "ollama":
        try:
            from langchain_ollama import ChatOllama
        except ImportError as exc:
            raise LLMUnavailable("ollama", "langchain-ollama") from exc
        return ChatOllama(model=model, base_url=settings.ollama_host)
    if provider == "openai":
        try:
            from langchain_openai import ChatOpenAI
        except ImportError as exc:
            raise LLMUnavailable("openai", "langchain-openai") from exc
        return ChatOpenAI(model=model, api_key=settings.openai_api_key or None)
    raise ValueError(f"unknown LLM provider '{provider}' (expected gemini/groq/ollama/openai)")


class LLMUnavailable(RuntimeError):
    """The selected provider's langchain package is not installed."""

    def __init__(self, provider: str, package: str):
        super().__init__(
            f"Provider '{provider}' needs the '{package}' package "
            f"(pip install {package}), or switch provider via PENTAI_*_PROVIDER."
        )


def specialist_chat_model(settings: Settings):
    """Cheap/fast tier the specialists run on (§12 cost tiering)."""
    return build_chat_model(settings.specialist_provider, settings.specialist_model, settings)


def orchestrator_chat_model(settings: Settings):
    """Strongest tier, reserved for orchestrator planning."""
    return build_chat_model(settings.orchestrator_provider, settings.orchestrator_model, settings)
