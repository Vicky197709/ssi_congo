"""
Service de gestion des notifications push
Pour l'instant, implémentation de base avec support futur pour django-push-notifications
"""
from django.utils import timezone
from apps.ssi.models import Notification
import logging

logger = logging.getLogger(__name__)


class PushNotificationService:
    """Service pour la gestion des notifications push"""
    
    @staticmethod
    def send_push_notification(user, title, message, notification_type='info', link=None):
        """
        Envoie une notification push à un utilisateur
        
        Args:
            user: CustomUser
            title: Titre de la notification
            message: Message de la notification
            notification_type: Type de notification (credential, revocation, expiration, presentation, system)
            link: Lien optionnel vers la ressource concernée
        
        Returns:
            Notification: L'objet notification créé
        """
        try:
            # Créer la notification en base de données
            notification = Notification.objects.create(
                user=user,
                type=notification_type.upper(),
                message=message,
                link=link or '',
                read=False
            )
            
            # Si l'utilisateur a un device token et les notifications push activées
            if user.device_token and user.push_notifications:
                # TODO: Intégrer avec django-push-notifications ou Firebase Cloud Messaging
                # Pour l'instant, on simule l'envoi
                logger.info(f"Push notification sent to {user.username}: {title}")
                
                # Exemple d'implémentation future avec django-push-notifications:
                # from push_notifications.models import APNSDevice, GCMDevice
                # device = GCMDevice.objects.get(registration_id=user.device_token)
                # device.send_message(message, extra={"title": title})
            
            return notification
            
        except Exception as e:
            logger.error(f"Error sending push notification: {str(e)}")
            return None
    
    @staticmethod
    def send_bulk_notification(users, title, message, notification_type='info', link=None):
        """
        Envoie une notification push à plusieurs utilisateurs
        
        Args:
            users: QuerySet de CustomUser
            title: Titre de la notification
            message: Message de la notification
            notification_type: Type de notification
            link: Lien optionnel
        
        Returns:
            int: Nombre de notifications envoyées
        """
        count = 0
        for user in users:
            if PushNotificationService.send_push_notification(user, title, message, notification_type, link):
                count += 1
        return count
    
    @staticmethod
    def notify_new_credential(credential):
        """
        Notifie l'utilisateur d'un nouveau credential reçu
        """
        if credential.holder and hasattr(credential.holder, 'user'):
            user = credential.holder.user
            if user.credential_notifications:
                return PushNotificationService.send_push_notification(
                    user=user,
                    title="Nouveau Credential Reçu",
                    message=f"Vous avez reçu un nouveau credential: {credential.schema.name}",
                    notification_type='credential',
                    link=f'/ssi/credential/{credential.id}/'
                )
        return None
    
    @staticmethod
    def notify_credential_revoked(credential, reason):
        """
        Notifie l'utilisateur d'une révocation de credential
        """
        if credential.holder and hasattr(credential.holder, 'user'):
            user = credential.holder.user
            if user.credential_notifications:
                return PushNotificationService.send_push_notification(
                    user=user,
                    title="Credential Révoqué",
                    message=f"Votre credential {credential.schema.name} a été révoqué. Raison: {reason}",
                    notification_type='revocation',
                    link=f'/ssi/credential/{credential.id}/'
                )
        return None
    
    @staticmethod
    def notify_credential_expiring(credential):
        """
        Notifie l'utilisateur d'un credential qui expire bientôt
        """
        if credential.holder and hasattr(credential.holder, 'user'):
            user = credential.holder.user
            if user.credential_notifications:
                return PushNotificationService.send_push_notification(
                    user=user,
                    title="Credential Expirant Bientôt",
                    message=f"Votre credential {credential.schema.name} expire le {credential.expires_at|date:'d/m/Y'}",
                    notification_type='expiration',
                    link=f'/ssi/credential/{credential.id}/'
                )
        return None
    
    @staticmethod
    def notify_presentation_request(presentation_request):
        """
        Notifie le holder d'une demande de présentation
        """
        if presentation_request.target_holder and hasattr(presentation_request.target_holder, 'user'):
            user = presentation_request.target_holder.user
            if user.presentation_notifications:
                verifier_name = presentation_request.verifier.user.username if hasattr(presentation_request.verifier, 'user') else "Un vérificateur"
                return PushNotificationService.send_push_notification(
                    user=user,
                    title="Demande de Présentation",
                    message=f"{verifier_name} demande une présentation: {presentation_request.purpose}",
                    notification_type='presentation',
                    link=f'/ssi/presentation-request/{presentation_request.id}/respond/'
                )
        return None
    
    @staticmethod
    def notify_presentation_received(presentation):
        """
        Notifie le verifier qu'une présentation a été reçue
        """
        if presentation.verifier and hasattr(presentation.verifier, 'user'):
            user = presentation.verifier.user
            if user.presentation_notifications:
                return PushNotificationService.send_push_notification(
                    user=user,
                    title="Présentation Reçue",
                    message=f"Présentation reçue de {presentation.holder.did|slice:':20'}...",
                    notification_type='presentation',
                    link=f'/ssi/verify-presentation/{presentation.id}/'
                )
        return None
    
    @staticmethod
    def notify_credential_requested(credential_request):
        """
        Notifie l'issuer d'une nouvelle demande de credential
        """
        if credential_request.issuer and hasattr(credential_request.issuer, 'user'):
            user = credential_request.issuer.user
            if user.credential_notifications:
                return PushNotificationService.send_push_notification(
                    user=user,
                    title="Nouvelle Demande de Credential",
                    message=f"Demande de {credential_request.schema.name} de la part de {credential_request.holder.did|slice:':20'}...",
                    notification_type='credential',
                    link=f'/ssi/requests-received/'
                )
        return None
    
    @staticmethod
    def notify_security_alert(security_alert):
        """
        Notifie l'admin d'une alerte de sécurité
        """
        if security_alert.user:
            return PushNotificationService.send_push_notification(
                user=security_alert.user,
                title="Alerte de Sécurité",
                message=f"{security_alert.title}: {security_alert.description}",
                notification_type='system',
                link='/admin_dashboard/security-alerts/'
            )
        return None
