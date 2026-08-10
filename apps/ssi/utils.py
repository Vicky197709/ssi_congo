"""
Utilitaires pour le module SSI
Validation JSON-LD, helpers divers
"""
import json
from typing import Dict, Any


def validate_json_ld(data: Dict[str, Any]) -> bool:
    """
    Valide qu'un document est conforme JSON-LD
    Vérifie la présence de @context
    """
    if not isinstance(data, dict):
        return False
    
    if "@context" not in data:
        return False
    
    return True


def format_did_for_display(did: str) -> str:
    """
    Formate un DID pour l'affichage
    Raccourcit le DID pour une meilleure lisibilité
    """
    if len(did) > 40:
        return f"{did[:20]}...{did[-20:]}"
    return did


def pretty_json(data: Any) -> str:
    """
    Retourne une représentation JSON pretty-printed
    """
    return json.dumps(data, indent=2, ensure_ascii=False)
