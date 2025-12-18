"""
LLM Service module implementing the Adapter Pattern for multiple LLM providers.
Supports streaming responses from Google Gemini and Groq.
"""
import google.generativeai as genai
from groq import Groq
from typing import AsyncGenerator, Literal
from config import get_settings


# Provider type hint
ProviderType = Literal["gemini", "groq"]


class LLMServiceError(Exception):
    """Custom exception for LLM service errors."""
    def __init__(self, provider: str, message: str):
        self.provider = provider
        self.message = message
        super().__init__(f"[{provider.upper()}] {message}")


class LLMService:
    """
    Adapter pattern implementation for multiple LLM providers.
    Provides a unified interface for getting streaming responses.
    """
    
    def __init__(self):
        self.settings = get_settings()
        self._setup_clients()
    
    def _setup_clients(self):
        """Initialize API clients for all providers."""
        # Configure Gemini
        genai.configure(api_key=self.settings.gemini_api_key)
        self.gemini_model = genai.GenerativeModel(self.settings.gemini_model)
        
        # Configure Groq
        self.groq_client = Groq(api_key=self.settings.groq_api_key)
    
    async def _stream_gemini(self, message: str) -> AsyncGenerator[str, None]:
        """
        Stream response from Google Gemini.
        
        Args:
            message: User's input message.
            
        Yields:
            Text chunks as they arrive.
        """
        try:
            response = self.gemini_model.generate_content(
                message,
                stream=True,
                generation_config=genai.types.GenerationConfig(
                    temperature=0.7,
                    max_output_tokens=2048,
                )
            )
            
            for chunk in response:
                if chunk.text:
                    yield chunk.text
                    
        except Exception as e:
            raise LLMServiceError("gemini", str(e))
    
    async def _stream_groq(self, message: str) -> AsyncGenerator[str, None]:
        """
        Stream response from Groq.
        
        Args:
            message: User's input message.
            
        Yields:
            Text chunks as they arrive.
        """
        try:
            stream = self.groq_client.chat.completions.create(
                model=self.settings.groq_model,
                messages=[
                    {
                        "role": "user",
                        "content": message
                    }
                ],
                temperature=0.7,
                max_tokens=2048,
                stream=True,
            )
            
            for chunk in stream:
                if chunk.choices[0].delta.content:
                    yield chunk.choices[0].delta.content
                    
        except Exception as e:
            raise LLMServiceError("groq", str(e))
    
    async def get_llm_response(
        self, 
        message: str, 
        provider: ProviderType = "groq"
    ) -> AsyncGenerator[str, None]:
        """
        Get a streaming response from the specified LLM provider.
        This is the main adapter method that routes to the appropriate provider.
        
        Args:
            message: User's input message.
            provider: LLM provider to use ("gemini" or "groq").
            
        Yields:
            Text chunks as they arrive from the LLM.
            
        Raises:
            LLMServiceError: If there's an error with the LLM provider.
            ValueError: If an invalid provider is specified.
        """
        if provider == "gemini":
            async for chunk in self._stream_gemini(message):
                yield chunk
        elif provider == "groq":
            async for chunk in self._stream_groq(message):
                yield chunk
        else:
            raise ValueError(f"Unsupported provider: {provider}. Use 'gemini' or 'groq'.")


# Singleton instance for reuse
_llm_service: LLMService | None = None


def get_llm_service() -> LLMService:
    """
    Get or create the LLM service singleton.
    """
    global _llm_service
    if _llm_service is None:
        _llm_service = LLMService()
    return _llm_service
