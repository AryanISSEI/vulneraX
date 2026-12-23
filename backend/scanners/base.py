from abc import ABC, abstractmethod
from typing import Optional
from core.scanner_context import ScannerContext
from core.finding import Finding
from core.endpoint import ParameterLocation, ParameterType


class BaseScanner(ABC):
    """
    Abstract Base Class for all VulneraX vulnerability scanners.
    Each scanner declares its capabilities (methods, locations, parameter types)
    and implements active probing over the ScannerContext.
    """
    name: str = "Base Scanner"
    category: str = "general"
    description: str = ""
    
    # Supported methods (GET, POST, etc.)
    supported_methods: list[str] = ["GET", "POST"]
    
    # Supported parameter locations (QUERY, BODY, PATH, MULTIPART, etc.)
    supported_locations: list[ParameterLocation] = [ParameterLocation.QUERY, ParameterLocation.BODY]
    
    # Supported parameter types (e.g. TEXT, URL, FILE, IDENTIFIER, etc.)
    supported_param_types: list[ParameterType] = [ParameterType.TEXT]

    @abstractmethod
    async def scan(self, context: ScannerContext) -> list[Finding]:
        """Execute vulnerability scan against endpoints in context and return findings."""
        pass
