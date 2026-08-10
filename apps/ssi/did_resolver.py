"""
DID Resolver - Résolution des DIDs conformes W3C DID Core
API REST pour la résolution des DIDs
"""
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from .models import DID
from .services import DIDManager


@require_http_methods(["GET"])
def resolve_did(request, did_value: str):
    """
    API REST pour résoudre un DID
    Retourne le DID Document au format JSON
    """
    did_document = DIDManager.resolve_did(did_value)
    
    if did_document:
        return JsonResponse({
            "did": did_value,
            "didDocument": did_document,
            "resolved": True
        })
    else:
        return JsonResponse({
            "did": did_value,
            "error": "DID not found",
            "resolved": False
        }, status=404)


@require_http_methods(["GET"])
def did_methods(request):
    """
    Retourne les méthodes DID supportées
    """
    return JsonResponse({
        "methods": ["ssi"],
        "didMethod": "ssi",
        "description": "Self-Sovereign Identity DID Method"
    })
