import pytest

from pentai.config import Settings
from pentai.llm import build_chat_model


def test_unknown_provider_raises():
    with pytest.raises(ValueError, match="unknown LLM provider"):
        build_chat_model("nonsense", "x", Settings())


def test_known_providers_dispatch_without_network():
    # Construction should not require a live API call; just that the right
    # langchain class is built for the provider name. Keys use env aliases, so
    # set them by attribute after construction.
    settings = Settings()
    settings.google_api_key = "k"
    settings.groq_api_key = "k"
    gemini = build_chat_model("gemini", "gemini-2.5-flash", settings)
    assert gemini.__class__.__name__ == "ChatGoogleGenerativeAI"
    groq = build_chat_model("groq", "llama-3.3-70b-versatile", settings)
    assert groq.__class__.__name__ == "ChatGroq"
