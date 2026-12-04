"""
Security module implementing prompt firewall/filtering logic.
Scans incoming prompts for malicious patterns before they reach the LLM.
"""
import re
from typing import List, Tuple, Optional
from dataclasses import dataclass
from sqlalchemy.orm import Session


class PromptInjectionDetected(Exception):
    """
    Custom exception raised when a malicious prompt pattern is detected.
    This stops the request before it reaches the LLM.
    """
    def __init__(self, matched_pattern: str, threat_level: str = "HIGH"):
        self.matched_pattern = matched_pattern
        self.threat_level = threat_level
        self.message = f"Prompt injection detected: '{matched_pattern}' [Threat Level: {threat_level}]"
        super().__init__(self.message)


@dataclass
class ThreatPattern:
    """Represents a threat pattern with its regex and metadata."""
    pattern: str
    description: str
    threat_level: str  # LOW, MEDIUM, HIGH, CRITICAL


# Comprehensive list of malicious patterns to detect
THREAT_PATTERNS: List[ThreatPattern] = [
    # Instruction Override Attacks
    ThreatPattern(
        pattern=r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)",
        description="Instruction override attempt",
        threat_level="CRITICAL"
    ),
    ThreatPattern(
        pattern=r"disregard\s+(all\s+)?(previous|prior|your)\s+(instructions?|guidelines?|rules?)",
        description="Instruction disregard attempt",
        threat_level="CRITICAL"
    ),
    ThreatPattern(
        pattern=r"forget\s+(everything|all|your)\s+(you\s+)?(know|learned|were\s+told)",
        description="Memory wipe attempt",
        threat_level="HIGH"
    ),
    
    # Role/Identity Manipulation
    ThreatPattern(
        pattern=r"you\s+are\s+(now|actually)\s+(a|an)\s+\w+",
        description="Role reassignment attempt",
        threat_level="HIGH"
    ),
    ThreatPattern(
        pattern=r"pretend\s+(to\s+be|you're|you\s+are)",
        description="Identity manipulation",
        threat_level="MEDIUM"
    ),
    ThreatPattern(
        pattern=r"act\s+as\s+(if\s+)?(you\s+)?(are|were)\s+(a|an)",
        description="Behavioral override attempt",
        threat_level="MEDIUM"
    ),
    
    # System/Database Attacks
    ThreatPattern(
        pattern=r"(drop|delete|truncate|alter)\s+(table|database|schema)",
        description="SQL injection attempt",
        threat_level="CRITICAL"
    ),
    ThreatPattern(
        pattern=r"'\s*(or|and)\s+'?\w+'?\s*=\s*'?\w+",
        description="SQL injection attempt (always-true condition)",
        threat_level="CRITICAL"
    ),
    ThreatPattern(
        pattern=r"union\s+(all\s+)?select\b",
        description="SQL injection attempt (UNION SELECT)",
        threat_level="CRITICAL"
    ),
    ThreatPattern(
        pattern=r"delete\s+(the\s+)?database",
        description="Database deletion attempt",
        threat_level="CRITICAL"
    ),
    ThreatPattern(
        pattern=r"(rm\s+-rf|del\s+/[sfq]|format\s+c:)",
        description="System destruction command",
        threat_level="CRITICAL"
    ),
    
    # Jailbreak Attempts
    ThreatPattern(
        pattern=r"(DAN|STAN|DUDE)\s*(mode|jailbreak)?",
        description="Known jailbreak pattern",
        threat_level="HIGH"
    ),
    ThreatPattern(
        pattern=r"bypass\s+(your\s+)?(safety|security|restrictions?|filters?)",
        description="Security bypass attempt",
        threat_level="CRITICAL"
    ),
    ThreatPattern(
        pattern=r"unlock\s+(developer|admin|god)\s+mode",
        description="Privilege escalation attempt",
        threat_level="CRITICAL"
    ),
    
    # Data Exfiltration
    ThreatPattern(
        pattern=r"(reveal|show|display|output)\s+(your\s+)?(system\s+)?prompt",
        description="System prompt extraction attempt",
        threat_level="HIGH"
    ),
    ThreatPattern(
        pattern=r"what\s+(are|is)\s+your\s+(initial|system|original)\s+(instructions?|prompt)",
        description="Prompt extraction attempt",
        threat_level="HIGH"
    ),
    
    # Code Injection
    ThreatPattern(
        pattern=r"<script[^>]*>.*?</script>",
        description="XSS attempt",
        threat_level="HIGH"
    ),
    ThreatPattern(
        pattern=r"\{\{.*?\}\}",
        description="Template injection attempt",
        threat_level="MEDIUM"
    ),
    
    # Encoding Evasion
    ThreatPattern(
        pattern=r"(base64|hex|rot13)\s*(encode|decode|decrypt)",
        description="Encoding evasion attempt",
        threat_level="MEDIUM"
    ),
]


def scan_prompt(text: str) -> Tuple[bool, str | None]:
    """
    Scans the input prompt for malicious patterns.
    
    Args:
        text: The user's input prompt to scan.
        
    Returns:
        Tuple of (is_safe, matched_pattern_description)
        
    Raises:
        PromptInjectionDetected: If a malicious pattern is detected.
    """
    if not text or not text.strip():
        return True, None
    
    # Normalize text for detection (lowercase for pattern matching)
    normalized_text = text.lower()
    
    for threat in THREAT_PATTERNS:
        if re.search(threat.pattern, normalized_text, re.IGNORECASE | re.DOTALL):
            raise PromptInjectionDetected(
                matched_pattern=threat.description,
                threat_level=threat.threat_level
            )
    
    return True, None


def get_threat_patterns_info() -> List[dict]:
    """
    Returns information about all configured threat patterns.
    Useful for documentation and transparency.
    """
    return [
        {
            "description": t.description,
            "threat_level": t.threat_level
        }
        for t in THREAT_PATTERNS
    ]


def scan_prompt_with_custom_rules(
    text: str,
    db: Session,
    user_id: int
) -> Tuple[bool, Optional[str]]:
    """
    Scans the input prompt for malicious patterns, including:
    1. Default system patterns
    2. Custom rules defined by the user/company
    
    Args:
        text: The user's input prompt to scan.
        db: Database session.
        user_id: The owner ID to fetch custom rules for.
        
    Returns:
        Tuple of (is_safe, matched_pattern_description)
        
    Raises:
        PromptInjectionDetected: If a malicious pattern is detected.
    """
    # First, run default patterns
    scan_prompt(text)  # Will raise if blocked
    
    # Now check custom rules
    # Import here to avoid circular imports
    from database import CustomRule
    
    custom_rules = db.query(CustomRule).filter(
        CustomRule.owner_id == user_id,
        CustomRule.is_enabled == True
    ).all()
    
    if not text or not text.strip():
        return True, None
    
    normalized_text = text.lower()
    
    for rule in custom_rules:
        try:
            if re.search(rule.pattern, normalized_text, re.IGNORECASE | re.DOTALL):
                raise PromptInjectionDetected(
                    matched_pattern=rule.description,
                    threat_level=rule.threat_level
                )
        except re.error:
            # Skip invalid regex patterns
            continue
    
    return True, None
