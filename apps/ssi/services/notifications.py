"""
Service de gestion des notifications push
"""
from django.utils import timezone
from django.core.cache import cache
from ..models import Notification, VerifiableCredential


class NotificationService:
    """Service de gestion des notifications push"""
    
    @staticmethod
    def send_notification(user, title, message, notification_type='system', related_credential=None, action_url=''):
        """
        Envoie une notification push à un utilisateur
        
        Args:
            user: CustomUser instance
            title: Titre de la notification
            message: Message de la notification
            notification_type: Type de notification (credential, revocation, expiration, presentation, system, security)
            related_credential: VerifiableCredential optionnel lié à la notification
            action_url: URL vers laquelle rediriger l'utilisateur
        
        Returns:
            Notification instance
        """
        # Créer la notification en base
        notification = Notification.objects.create(
            user=user,
            title=title,
            message=message,
            notification_type=notification_type,
            related_credential=related_credential,
            action_url=action_url
        )
        
        # Mettre à jour le cache des notifications non lues
        cache_key = f'unread_notifications_{user.id}'
        cache.incr(cache_key, ignore_key_check=True)
        
        # Note: Pour les vraies notifications push, il faudrait intégrer
        # un service comme Firebase Cloud Messaging, OneSignal, etc.
        # Pour l'instant, les notifications sont stockées en base et affichées dans l'interface
        
        return notification
    
    @staticmethod
    def notify_new_credential(credential):
        """
        Notifie l'utilisateur d'un nouveau credential reçu
        
        Args:
            credential: VerifiableCredential instance
        """
        # Récupérer le holder depuis le DID
        holder = credential.holder.user
        
        NotificationService.send_notification(
            user=holder,
            title="Nouveau Credential Reçu",
            message=f"Vous avez reçu un nouveau credential: {credential.schema.name}",
            notification_type='credential',
            related_credential=credential,
            action_url=f'/ssi/holder/credential/{credential.id}/'
        )
    
    @staticmethod
    def notify_revocation(credential, reason=''):
        """
        Notifie l'utilisateur d'une révocation de credential
        
        Args:
            credential: VerifiableCredential instance
            reason: Raison de la révocation
        """
        holder = credential.holder.user
        
        message = f"Le credential {credential.schema.name} a été révoqué"
        if reason:
            message += f". Raison: {reason}"
        
        NotificationService.send_notification(
            user=holder,
            title="Credential Révoqué",
            message=message,
            notification_type='revocation',
            related_credential=credential,
            action_url=f'/ssi/holder/credential/{credential.id}/'
        )
    
    @staticmethod
    def notify_expiration(credential):
        """
        Notifie l'utilisateur d'un credential expirant bientôt
        
        Args:
            credential: VerifiableCredential instance
        """
        holder = credential.holder.user
        
        NotificationService.send_notification(
            user=holder,
            title="Credential Expirant Bientôt",
            message=f"Le credential {credential.schema.name} expire bientôt. Veuillez le renouveler.",
            notification_type='expiration',
            related_credential=credential,
            action_url=f'/ssi/holder/credential/{credential.id}/'
        )
    
    @staticmethod
    def notify_presentation_request(presentation_request):
        """
        Notifie le holder d'une demande de présentation
        
        Args:
            presentation_request: PresentationRequest instance
        """
        holder = presentation_request.holder.user
        
        NotificationService.send_notification(
            user=holder,
            title="Demande de Présentation",
            message=f"Un verifier demande une présentation de vos credentials.",
            notification_type='presentation',
            action_url=f'/ssi/holder/presentations/{presentation_request.id}/'
        )
    
    @staticmethod
    def notify_presentation_verified(presentation):
        """
        Notifie le holder que sa présentation a été vérifiée
        
        Args:
            presentation: SelectivePresentation instance
        """
        holder = presentation.holder.user
        
        status = "acceptée" if presentation.is_valid else "refusée"
        
        NotificationService.send_notification(
            user=holder,
            title="Présentation Vérifiée",
            message=f"Votre présentation a été {status} par le verifier.",
            notification_type='presentation',
            related_credential=presentation.credential,
            action_url=f'/ssi/holder/presentation/{presentation.id}/'
        )
    
    @staticmethod
    def notify_security_alert(user, alert_type, message):
        """
        Notifie l'utilisateur d'une alerte de sécurité
        
        Args:
            user: CustomUser instance
            alert_type: Type d'alerte (login_attempt, password_change, etc.)
            message: Message de l'alerte
        """
        NotificationService.send_notification(
            user=user,
            title=f"Alerte de Sécurité: {alert_type}",
            message=message,
            notification_type='security',
            action_url='/accounts/security/'
        )
    
    @staticmethod
    def get_unread_count(user):
        """
        Retourne le nombre de notifications non lues pour un utilisateur
        
        Args:
            user: CustomUser instance
        
        Returns:
            int: Nombre de notifications non lues
        """
        cache_key = f'unread_notifications_{user.id}'
        count = cache.get(cache_key)
        
        if count is None:
            count = Notification.objects.filter(user=user, is_read=False).count()
            cache.set(cache_key, count, timeout=300)  # Cache pour 5 minutes
        
        return count
    
    @staticmethod
    def mark_all_as_read(user):
        """
        Marque toutes les notifications d'un utilisateur comme lues
        
        Args:
            user: CustomUser instance
        """
        Notification.objects.filter(user=user, is_read=False).update(
            is_read=True,
            read_at=timezone.now()
        )
        
        # Mettre à jour le cache
        cache_key = f'unread_notifications_{user.id}'
        cache.set(cache_key, 0, timeout=300)
    
    @staticmethod
    def get_recent_notifications(user, limit=10):
        """
        Retourne les notifications récentes d'un utilisateur
        
        Args:
            user: CustomUser instance
            limit: Nombre maximum de notifications à retourner
        
        Returns:
            QuerySet: Notifications récentes
        """
        return Notification.objects.filter(user=user).order_by('-created_at')[:limit]
    
    @staticmethod
    def check_expiring_credentials():
        """
        Vérifie les credentials qui expirent bientôt et envoie des notifications
        Cette méthode devrait être appelée périodiquement (ex: via Celery beat)
        """
        from datetime import timedelta
        
        # Credentials qui expirent dans les 7 jours
        expiry_threshold = timezone.now() + timedelta(days=7)
        
        expiring_credentials = VerifiableCredential.objects.filter(
            status='active',
            expires_at__lte=expiry_threshold,
            expires_at__gt=timezone.now()
        )
        
        for credential in expiring_credentials:
            # Vérifier si une notification a déjà été envoyée
            notification_exists = Notification.objects.filter(
                user=credential.holder.user,
                notification_type='expiration',
                related_credential=credential
            ).exists()
            
            if not notification_exists:
                NotificationService.notify_expiration(credential)
