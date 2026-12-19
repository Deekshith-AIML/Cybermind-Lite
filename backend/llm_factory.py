"""LLM provider factory for CyberMind Lite."""

import os

from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI

load_dotenv()


def _resolve_api_key(api_key: str | None, env_var: str) -> str:
    """Return a stripped API key or raise a clear configuration error."""
    resolved_key = (api_key or "").strip() or os.getenv(env_var, "").strip()
    if not resolved_key:
        raise ValueError(
            f"Missing API key for provider. Pass api_key or set the {env_var} environment variable."
        )
    return resolved_key


def get_llm(
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    temperature: float = 0.0,
):
    """Create a chat model for Ollama, Gemini, Groq, or OpenRouter."""
    provider = (provider or os.getenv("LLM_PROVIDER", "ollama")).strip().lower()

    if provider == "ollama":
        return ChatOllama(
            model=model or os.getenv("OLLAMA_MODEL", "qwen2.5:7b"),
            base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
            temperature=temperature,
        )

    if provider == "gemini":
        resolved_key = _resolve_api_key(api_key, "GEMINI_API_KEY")
        return ChatGoogleGenerativeAI(
            model=model or os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
            google_api_key=resolved_key,
            temperature=temperature,
        )

    if provider == "groq":
        resolved_key = _resolve_api_key(api_key, "GROQ_API_KEY")
        return ChatGroq(
            model=model or os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
            api_key=resolved_key,
            temperature=temperature,
        )

    if provider == "openrouter":
        resolved_key = _resolve_api_key(api_key, "OPENROUTER_API_KEY")
        return ChatOpenAI(
            model=model
            or os.getenv(
                "OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free"
            ),
            api_key=resolved_key,
            base_url="https://openrouter.ai/api/v1",
            temperature=temperature,
        )

    raise ValueError(
        f"Unsupported LLM provider: {provider!r}. "
        "Valid options are: ollama, gemini, groq, openrouter."
    )
