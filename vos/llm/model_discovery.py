"""Model discovery for LLM providers."""

import logging
from typing import Optional

import httpx

logger = logging.getLogger(__name__)


async def discover_openrouter_models(api_key: str) -> list[dict]:
    """Discover available models from OpenRouter."""
    try:
        async with httpx.AsyncClient(
            base_url="https://openrouter.ai/api/v1",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=30.0,
        ) as client:
            response = await client.get("/models")
            
            if response.status_code != 200:
                logger.error(f"Failed to fetch OpenRouter models: {response.status_code}")
                return []
            
            data = response.json()
            models = data.get("data", [])
            
            # Filter to chat/completion models
            chat_models = []
            for model in models:
                if model.get("architecture", {}).get("modality") == "text->text":
                    chat_models.append({
                        "id": model.get("id"),
                        "name": model.get("name"),
                        "context_length": model.get("context_length"),
                        "pricing": model.get("pricing", {}),
                    })
            
            return chat_models
            
    except Exception as e:
        logger.error(f"Error discovering OpenRouter models: {e}")
        return []


async def discover_nvidia_models(api_key: str) -> list[dict]:
    """Discover available models from NVIDIA NIM."""
    try:
        async with httpx.AsyncClient(
            base_url="https://integrate.api.nvidia.com/v1",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=30.0,
        ) as client:
            response = await client.get("/models")
            
            if response.status_code != 200:
                logger.error(f"Failed to fetch NVIDIA models: {response.status_code}")
                return []
            
            data = response.json()
            models = data.get("data", [])
            
            return [
                {
                    "id": model.get("id"),
                    "name": model.get("name", model.get("id")),
                }
                for model in models
            ]
            
    except Exception as e:
        logger.error(f"Error discovering NVIDIA models: {e}")
        return []


async def discover_groq_models(api_key: str) -> list[dict]:
    """Discover available models from Groq."""
    try:
        async with httpx.AsyncClient(
            base_url="https://api.groq.com/openai/v1",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=30.0,
        ) as client:
            response = await client.get("/models")
            
            if response.status_code != 200:
                logger.error(f"Failed to fetch Groq models: {response.status_code}")
                return []
            
            data = response.json()
            models = data.get("data", [])
            
            return [
                {
                    "id": model.get("id"),
                    "name": model.get("id"),
                }
                for model in models
            ]
            
    except Exception as e:
        logger.error(f"Error discovering Groq models: {e}")
        return []