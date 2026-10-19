"""
RBAC (Role-Based Access Control) System
Permissions and decorators for role-based access control
"""
from functools import wraps
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect
from django.contrib import messages


class RolePermissions:
    """Définition des permissions par rôle"""
    
    # Admin permissions
    ADMIN_DASHBOARD = 'admin_dashboard'
    ADMIN_MANAGE_USERS = 'admin_manage_users'
    ADMIN_VALIDATE_TRUST = 'admin_validate_trust'
    ADMIN_VIEW_AUDITS = 'admin_view_audits'
    ADMIN_SUPERVISION = 'admin_supervision'
    
    # Holder permissions
    HOLDER_DASHBOARD = 'holder_dashboard'
    HOLDER_CREATE_DID = 'holder_create_did'
    HOLDER_MANAGE_WALLET = 'holder_manage_wallet'
    HOLDER_VIEW_CREDENTIALS = 'holder_view_credentials'
    HOLDER_PRESENT_CREDENTIALS = 'holder_present_credentials'
    HOLDER_VIEW_HISTORY = 'holder_view_history'
    
    # Issuer permissions
    ISSUER_DASHBOARD = 'issuer_dashboard'
    ISSUER_CREATE_SCHEMA = 'issuer_create_schema'
    ISSUER_ISSUE_CREDENTIALS = 'issuer_issue_credentials'
    ISSUER_REVOKE_CREDENTIALS = 'issuer_revoke_credentials'
    ISSUER_VIEW_ISSUED = 'issuer_view_issued'
    
    # Verifier permissions
    VERIFIER_DASHBOARD = 'verifier_dashboard'
    VERIFIER_REQUEST_PRESENTATION = 'verifier_request_presentation'
    VERIFIER_VERIFY_PRESENTATION = 'verifier_verify_presentation'
    VERIFIER_VIEW_HISTORY = 'verifier_view_history'
    
    # Financial permissions (for holders)
    FINANCIAL_DASHBOARD = 'financial_dashboard'
    FINANCIAL_KYC = 'financial_kyc'
    FINANCIAL_LOAN_REQUEST = 'financial_loan_request'
    FINANCIAL_CREDIT_SCORE = 'financial_credit_score'


# Mapping des permissions par rôle
ROLE_PERMISSIONS = {
    'admin': [
        RolePermissions.ADMIN_DASHBOARD,
        RolePermissions.ADMIN_MANAGE_USERS,
        RolePermissions.ADMIN_VALIDATE_TRUST,
        RolePermissions.ADMIN_VIEW_AUDITS,
        RolePermissions.ADMIN_SUPERVISION,
    ],
    'holder': [
        RolePermissions.HOLDER_DASHBOARD,
        RolePermissions.HOLDER_CREATE_DID,
        RolePermissions.HOLDER_MANAGE_WALLET,
        RolePermissions.HOLDER_VIEW_CREDENTIALS,
        RolePermissions.HOLDER_PRESENT_CREDENTIALS,
        RolePermissions.HOLDER_VIEW_HISTORY,
        RolePermissions.FINANCIAL_DASHBOARD,
        RolePermissions.FINANCIAL_KYC,
        RolePermissions.FINANCIAL_LOAN_REQUEST,
        RolePermissions.FINANCIAL_CREDIT_SCORE,
    ],
    'issuer': [
        RolePermissions.ISSUER_DASHBOARD,
        RolePermissions.ISSUER_CREATE_SCHEMA,
        RolePermissions.ISSUER_ISSUE_CREDENTIALS,
        RolePermissions.ISSUER_REVOKE_CREDENTIALS,
        RolePermissions.ISSUER_VIEW_ISSUED,
    ],
    'verifier': [
        RolePermissions.VERIFIER_DASHBOARD,
        RolePermissions.VERIFIER_REQUEST_PRESENTATION,
        RolePermissions.VERIFIER_VERIFY_PRESENTATION,
        RolePermissions.VERIFIER_VIEW_HISTORY,
    ],
}


def has_permission(user, permission):
    """
    Vérifie si un utilisateur a une permission spécifique
    """
    if not user.is_authenticated:
        return False
    
    if user.is_superuser:
        return True
    
    user_permissions = ROLE_PERMISSIONS.get(user.user_type, [])
    return permission in user_permissions


def require_permission(permission):
    """
    Décorateur pour vérifier une permission spécifique
    """
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def _wrapped_view(request, *args, **kwargs):
            if not has_permission(request.user, permission):
                raise PermissionDenied("Vous n'avez pas la permission d'accéder à cette page.")
            return view_func(request, *args, **kwargs)
        return _wrapped_view
    return decorator


def require_role(role):
    """
    Décorateur pour vérifier un rôle spécifique
    """
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def _wrapped_view(request, *args, **kwargs):
            if request.user.user_type != role and not request.user.is_superuser:
                raise PermissionDenied("Vous n'avez pas le rôle requis pour accéder à cette page.")
            return view_func(request, *args, **kwargs)
        return _wrapped_view
    return decorator


def require_trust_anchor(view_func):
    """
    Décorateur pour vérifier que l'utilisateur est un trust anchor validé par l'admin
    """
    @wraps(view_func)
    @login_required
    def _wrapped_view(request, *args, **kwargs):
        if not request.user.is_trust_anchor and not request.user.is_superuser:
            messages.warning(
                request,
                "Votre compte doit être validé comme trust anchor par un administrateur "
                "pour accéder à cette fonctionnalité."
            )
            return redirect('home')
        return view_func(request, *args, **kwargs)
    return _wrapped_view


def require_admin(view_func):
    """
    Décorateur pour vérifier que l'utilisateur est admin
    """
    @wraps(view_func)
    @login_required
    def _wrapped_view(request, *args, **kwargs):
        if request.user.user_type != 'admin' and not request.user.is_superuser:
            raise PermissionDenied("Accès réservé aux administrateurs.")
        return view_func(request, *args, **kwargs)
    return _wrapped_view


def require_holder(view_func):
    """
    Décorateur pour vérifier que l'utilisateur est holder
    """
    @wraps(view_func)
    @login_required
    def _wrapped_view(request, *args, **kwargs):
        if request.user.user_type != 'holder' and not request.user.is_superuser:
            raise PermissionDenied("Accès réservé aux holders.")
        return view_func(request, *args, **kwargs)
    return _wrapped_view


def require_issuer(view_func):
    """
    Décorateur pour vérifier que l'utilisateur est issuer
    """
    @wraps(view_func)
    @login_required
    def _wrapped_view(request, *args, **kwargs):
        if request.user.user_type != 'issuer' and not request.user.is_superuser:
            raise PermissionDenied("Accès réservé aux issuers.")
        return view_func(request, *args, **kwargs)
    return _wrapped_view


def require_verifier(view_func):
    """
    Décorateur pour vérifier que l'utilisateur est verifier
    """
    @wraps(view_func)
    @login_required
    def _wrapped_view(request, *args, **kwargs):
        if request.user.user_type != 'verifier' and not request.user.is_superuser:
            raise PermissionDenied("Accès réservé aux verifiers.")
        return view_func(request, *args, **kwargs)
    return _wrapped_view
