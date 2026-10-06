"""
Middleware simplifié pour RBAC, session timeout et application des préférences utilisateur
"""
from django.shortcuts import redirect
from django.contrib import messages
from django.utils import timezone
from datetime import timedelta, datetime, timezone as dt_timezone


class UserPreferencesMiddleware:
    """
    Middleware pour appliquer les préférences utilisateur (thème, langue, timezone)
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Appliquer les préférences utilisateur si connecté
        if request.user.is_authenticated:
            # Appliquer le thème
            request.user_theme = getattr(request.user, 'theme', 'light')
            
            # Appliquer la langue
            request.user_language = getattr(request.user, 'language', 'fr')
            
            # Appliquer le timezone
            request.user_timezone = getattr(request.user, 'timezone', 'Africa/Kinshasa')
        
        response = self.get_response(request)
        return response


class SessionMiddleware:
    """
    Middleware simplifié pour la gestion des sessions et timeout
    """
    def __init__(self, get_response):
        self.get_response = get_response
    
    def __call__(self, request):
        if request.user.is_authenticated:
            last_activity = request.session.get('last_activity')
            session_timeout = 30  # 30 minutes
            
            if last_activity:
                try:
                    last_activity_timestamp = float(last_activity)
                    current_timestamp = timezone.now().timestamp()
                    time_diff_seconds = current_timestamp - last_activity_timestamp
                    
                    if time_diff_seconds > session_timeout * 60:
                        # Ne flush que si le wallet n'est pas déverrouillé
                        # pour éviter de perdre l'état du wallet pendant l'utilisation
                        wallet_unlocked = request.session.get('wallet_unlocked', False)
                        if not wallet_unlocked:
                            request.session.flush()
                            messages.warning(request, 'Session expirée. Veuillez vous reconnecter.')
                            return redirect('accounts:login')
                        else:
                            # Si wallet déverrouillé, juste mettre à jour l'activité
                            request.session['last_activity'] = str(timezone.now().timestamp())
                except (ValueError, TypeError, AttributeError) as e:
                    # Si last_activity n'est pas valide, réinitialiser sans déconnecter
                    print(f"Session middleware error: {e}")
                    request.session['last_activity'] = str(timezone.now().timestamp())
            
            # Mettre à jour la dernière activité (en secondes depuis epoch)
            request.session['last_activity'] = str(timezone.now().timestamp())
        
        return self.get_response(request)


class RBACMiddleware:
    """
    Middleware pour renforcer le RBAC et bloquer les accès non autorisés
    """
    def __init__(self, get_response):
        self.get_response = get_response
    
    def __call__(self, request):
        if not request.user.is_authenticated:
            return self.get_response(request)
        
        # Définir les restrictions par rôle (seulement les préfixes bloqués)
        role_restrictions = {
            'holder': {
                'blocked_prefixes': ['/ssi/issuer/', '/ssi/verifier/', '/admin_dashboard/'],
            },
            'issuer': {
                'blocked_prefixes': ['/ssi/holder/', '/ssi/verifier/', '/admin_dashboard/', '/financial/'],
            },
            'verifier': {
                'blocked_prefixes': ['/ssi/holder/', '/ssi/issuer/', '/admin_dashboard/', '/financial/'],
            },
            'admin': {
                'blocked_prefixes': ['/ssi/holder/', '/ssi/issuer/', '/ssi/verifier/', '/financial/'],
            },
        }
        
        user_role = request.user.user_type
        if user_role in role_restrictions:
            restrictions = role_restrictions[user_role]
            
            # Vérifier les préfixes bloqués
            for blocked_prefix in restrictions['blocked_prefixes']:
                if request.path.startswith(blocked_prefix):
                    messages.error(request, f'Accès refusé: Les utilisateurs de type {user_role} ne peuvent pas accéder à cette page.')
                    return redirect('home')
        
        return self.get_response(request)
