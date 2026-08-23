"""
Service de sécurité pour la détection automatique des alertes
Détection des activités suspectes et des menaces de sécurité
"""
from django.utils import timezone
from django.db.models import Count, Q
from datetime import timedelta
from .models import SecurityAlert
from apps.ssi.models import AuditLog, VerifiableCredential
from apps.accounts.models import CustomUser


class SecurityService:
    """Service pour la détection automatique des alertes de sécurité"""
    
    @staticmethod
    def detect_failed_login_attempts(user, ip_address):
        """
        Détecte les échecs de connexion répétés
        """
        from django.core.cache import cache
        
        # Clé pour le compteur d'échecs
        cache_key = f'failed_login_{user.username}_{ip_address}'
        failed_count = cache.get(cache_key, 0)
        failed_count += 1
        cache.set(cache_key, failed_count, 3600)  # 1 heure
        
        # Créer une alerte si trop d'échecs
        if failed_count >= 5:
            SecurityAlert.objects.create(
                user=user,
                title='Tentatives de connexion échouées',
                description=f'{failed_count} tentatives de connexion échouées détectées depuis {ip_address}',
                severity='high',
                status='open'
            )
    
    @staticmethod
    def clear_failed_login_attempts(user, ip_address):
        """
        Réinitialise le compteur d'échecs après une connexion réussie
        """
        from django.core.cache import cache
        cache_key = f'failed_login_{user.username}_{ip_address}'
        cache.delete(cache_key)
    
    @staticmethod
    def detect_suspicious_credential_activity():
        """
        Détecte les activités suspectes sur les credentials
        Ex: Plus de 500 credentials émis en une heure
        """
        one_hour_ago = timezone.now() - timedelta(hours=1)
        
        # Compter les credentials émis dans la dernière heure
        credentials_issued = VerifiableCredential.objects.filter(
            issued_at__gte=one_hour_ago
        ).count()
        
        if credentials_issued > 500 and credentials_issued % 100 == 0:
            # Créer une alerte tous les 100 credentials au-dessus de 500
            SecurityAlert.objects.create(
                title='Activité suspecte: Émission massive de credentials',
                description=f'{credentials_issued} credentials émis dans la dernière heure',
                severity='critical',
                status='open'
            )
    
    @staticmethod
    def detect_unusual_revocation_activity():
        """
        Détecte les révocations anormales
        Ex: Plus de 50 credentials révoqués en une heure
        """
        one_hour_ago = timezone.now() - timedelta(hours=1)
        
        credentials_revoked = VerifiableCredential.objects.filter(
            revoked_at__gte=one_hour_ago,
            status='revoked'
        ).count()
        
        if credentials_revoked > 50:
            SecurityAlert.objects.create(
                title='Activité suspecte: Révocations massives',
                description=f'{credentials_revoked} credentials révoqués dans la dernière heure',
                severity='high',
                status='open'
            )
    
    @staticmethod
    def detect_multiple_failed_wallet_unlocks(user):
        """
        Détecte les échecs répétés de déverrouillage de wallet
        """
        from django.core.cache import cache
        
        cache_key = f'failed_wallet_unlock_{user.username}'
        failed_count = cache.get(cache_key, 0)
        failed_count += 1
        cache.set(cache_key, failed_count, 3600)
        
        if failed_count >= 10:
            SecurityAlert.objects.create(
                user=user,
                title='Échecs répétés de déverrouillage de wallet',
                description=f'{failed_count} tentatives de déverrouillage échouées',
                severity='high',
                status='open'
            )
    
    @staticmethod
    def detect_unusual_presentation_activity():
        """
        Détecte les activités de présentation inhabituelles
        Ex: Plus de 100 présentations en une heure par un même verifier
        """
        one_hour_ago = timezone.now() - timedelta(hours=1)
        
        from apps.ssi.models import SelectivePresentation
        
        # Grouper par verifier et compter
        presentations_by_verifier = SelectivePresentation.objects.filter(
            created_at__gte=one_hour_ago
        ).values('verifier').annotate(
            count=Count('id')
        )
        
        for item in presentations_by_verifier:
            if item['count'] > 100:
                SecurityAlert.objects.create(
                    title='Activité suspecte: Présentations massives',
                    description=f'{item["count"]} présentations créées par un verifier en une heure',
                    severity='medium',
                    status='open'
                )
    
    @staticmethod
    def detect_expired_credentials_without_notification():
        """
        Détecte les credentials expirés sans notification au holder
        """
        from apps.ssi.models import Notification
        
        # Credentials expirés depuis plus de 24h
        yesterday = timezone.now() - timedelta(days=1)
        expired_credentials = VerifiableCredential.objects.filter(
            status='active',
            expires_at__lt=yesterday
        )
        
        for credential in expired_credentials:
            # Vérifier si une notification d'expiration existe
            notification_exists = Notification.objects.filter(
                user=credential.holder.user,
                type='CREDENTIAL_EXPIRED',
                link__contains=str(credential.id)
            ).exists()
            
            if not notification_exists:
                # Marquer comme expiré et créer une alerte
                credential.status = 'expired'
                credential.save()
                
                SecurityAlert.objects.create(
                    user=credential.holder.user,
                    title='Credential expiré non notifié',
                    description=f'Le credential {credential.schema.name} a expiré sans notification',
                    severity='low',
                    status='open'
                )
    
    @staticmethod
    def run_all_checks():
        """
        Exécute toutes les vérifications de sécurité
        À appeler périodiquement (ex: toutes les heures)
        """
        SecurityService.detect_suspicious_credential_activity()
        SecurityService.detect_unusual_revocation_activity()
        SecurityService.detect_unusual_presentation_activity()
        SecurityService.detect_expired_credentials_without_notification()
