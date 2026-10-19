"""
Service de gestion des notifications in-app
Toutes les notifications utilisent le modèle Notification
(title, message, notification_type, related_credential, action_url).
"""
from django.utils import timezone
from django.core.cache import cache

from ..models import Notification, VerifiableCredential


class NotificationService:
    """Service de gestion des notifications"""

    @staticmethod
    def send_notification(user, title, message, notification_type='system', related_credential=None, action_url=''):
        """
        Envoie une notification in-app à un utilisateur.

        Args:
            user: CustomUser instance
            title: Titre de la notification
            message: Message de la notification
            notification_type: credential | revocation | expiration | presentation | system | security
            related_credential: VerifiableCredential optionnel lié à la notification
            action_url: URL vers laquelle rediriger l'utilisateur

        Returns:
            Notification instance
        """
        if user is None:
            return None

        notification = Notification.objects.create(
            user=user,
            title=title,
            message=message,
            notification_type=notification_type,
            related_credential=related_credential,
            action_url=action_url
        )

        # Mettre à jour le cache des notifications non lues (source de vérité: la BDD)
        cache_key = f'unread_notifications_{user.id}'
        unread = Notification.objects.filter(user=user, is_read=False).count()
        cache.set(cache_key, unread, timeout=300)

        return notification

    # ============ CREDENTIALS ============

    @staticmethod
    def notify_new_credential(credential):
        """Notifie le holder d'un nouveau credential reçu (émission ou approbation de demande)"""
        holder = credential.holder.user
        return NotificationService.send_notification(
            user=holder,
            title="Nouveau Credential Reçu",
            message=f"Vous avez reçu un nouveau credential: {credential.schema.name}",
            notification_type='credential',
            related_credential=credential,
            action_url=f'/ssi/holder/credential/{credential.id}/'
        )

    @staticmethod
    def notify_credential_issued(credential):
        """Alias explicite: credential émis par l'issuer"""
        return NotificationService.notify_new_credential(credential)

    @staticmethod
    def notify_credential_requested(credential_request):
        """Notifie l'issuer d'une nouvelle demande de credential"""
        issuer_user = credential_request.issuer.user if credential_request.issuer else None
        if issuer_user is None:
            return None
        holder_short = credential_request.holder.did[:25]
        return NotificationService.send_notification(
            user=issuer_user,
            title="Nouvelle Demande de Credential",
            message=(
                f"Nouvelle demande de credential ({credential_request.schema.name}) "
                f"de la part du holder {holder_short}..."
            ),
            notification_type='credential',
            action_url='/ssi/requests-received/'
        )

    @staticmethod
    def notify_credential_request_rejected(credential_request):
        """Notifie le holder du rejet de sa demande de credential"""
        holder_user = credential_request.holder.user if credential_request.holder else None
        if holder_user is None:
            return None
        reason = credential_request.rejection_reason or "Aucune raison communiquée"
        return NotificationService.send_notification(
            user=holder_user,
            title="Demande de Credential Rejetée",
            message=(
                f"Votre demande de credential ({credential_request.schema.name}) a été rejetée. "
                f"Raison: {reason}"
            ),
            notification_type='credential',
            action_url='/ssi/my-requests/'
        )

    @staticmethod
    def notify_revocation(credential, reason=''):
        """Notifie le holder d'une révocation de credential"""
        message = f"Le credential {credential.schema.name} a été révoqué"
        if reason:
            message += f". Raison: {reason}"

        return NotificationService.send_notification(
            user=credential.holder.user,
            title="Credential Révoqué",
            message=message,
            notification_type='revocation',
            related_credential=credential,
            action_url=f'/ssi/holder/credential/{credential.id}/'
        )

    @staticmethod
    def notify_credential_revoked(credential, reason=''):
        """Alias explicite: révocation de credential"""
        return NotificationService.notify_revocation(credential, reason)

    @staticmethod
    def notify_expiration(credential):
        """Notifie le holder d'un credential expirant bientôt"""
        return NotificationService.send_notification(
            user=credential.holder.user,
            title="Credential Expirant Bientôt",
            message=f"Le credential {credential.schema.name} expire bientôt. Veuillez le renouveler.",
            notification_type='expiration',
            related_credential=credential,
            action_url=f'/ssi/holder/credential/{credential.id}/'
        )

    # ============ PRÉSENTATIONS ============

    @staticmethod
    def notify_presentation_request(presentation_request):
        """Notifie le holder d'une demande de présentation du verifier"""
        holder_user = presentation_request.target_holder.user if presentation_request.target_holder else None
        if holder_user is None:
            return None
        verifier = presentation_request.verifier
        verifier_name = verifier.user.username if verifier and hasattr(verifier, 'user') else "Un vérificateur"
        return NotificationService.send_notification(
            user=holder_user,
            title="Demande de Présentation",
            message=f"{verifier_name} demande une présentation: {presentation_request.purpose}",
            notification_type='presentation',
            action_url=f'/ssi/holder/requests/{presentation_request.id}/'
        )

    @staticmethod
    def notify_presentation_request_rejected(presentation_request):
        """Notifie le verifier qu'un holder a rejeté sa demande de présentation"""
        verifier_user = presentation_request.verifier.user if presentation_request.verifier else None
        if verifier_user is None:
            return None
        return NotificationService.send_notification(
            user=verifier_user,
            title="Demande de Présentation Rejetée",
            message=(
                f"Le holder {presentation_request.target_holder.did[:25]}... a rejeté "
                f"votre demande de présentation."
            ),
            notification_type='presentation',
            action_url='/ssi/verifier/'
        )

    @staticmethod
    def notify_presentation_received(presentation):
        """Notifie le verifier qu'une présentation a été reçue (à vérifier)"""
        verifier_user = presentation.verifier.user if presentation.verifier else None
        if verifier_user is None:
            return None
        return NotificationService.send_notification(
            user=verifier_user,
            title="Présentation Reçue",
            message=f"Présentation reçue du holder {presentation.holder.did[:25]}... à vérifier.",
            notification_type='presentation',
            action_url=f'/ssi/verifier/verify/{presentation.id}/'
        )

    @staticmethod
    def notify_presentation_verified(presentation):
        """Notifie le holder du résultat de vérification de sa présentation"""
        holder_user = presentation.holder.user if presentation.holder else None
        if holder_user is None:
            return None
        status = "acceptée" if presentation.verified else "refusée"
        return NotificationService.send_notification(
            user=holder_user,
            title="Présentation Vérifiée",
            message=f"Votre présentation a été {status} par le verifier.",
            notification_type='presentation',
            action_url=f'/ssi/holder/presentation/{presentation.id}/'
        )

    # ============ SÉCURITÉ / SYSTÈME ============

    @staticmethod
    def notify_security_alert(user, alert_type, message):
        """Notifie un utilisateur d'une alerte de sécurité"""
        return NotificationService.send_notification(
            user=user,
            title=f"Alerte de Sécurité: {alert_type}",
            message=message,
            notification_type='security',
            action_url='/accounts/security/'
        )

    # ============ UTILITAIRES ============

    @staticmethod
    def get_unread_count(user):
        """Retourne le nombre de notifications non lues pour un utilisateur"""
        cache_key = f'unread_notifications_{user.id}'
        count = cache.get(cache_key)

        if count is None:
            count = Notification.objects.filter(user=user, is_read=False).count()
            cache.set(cache_key, count, timeout=300)  # Cache pour 5 minutes

        return count

    @staticmethod
    def mark_all_as_read(user):
        """Marque toutes les notifications d'un utilisateur comme lues"""
        Notification.objects.filter(user=user, is_read=False).update(
            is_read=True,
            read_at=timezone.now()
        )

        cache_key = f'unread_notifications_{user.id}'
        cache.set(cache_key, 0, timeout=300)

    @staticmethod
    def get_recent_notifications(user, limit=10):
        """Retourne les notifications récentes d'un utilisateur"""
        return Notification.objects.filter(user=user).order_by('-created_at')[:limit]

    @staticmethod
    def check_expiring_credentials():
        """
        Vérifie les credentials qui expirent bientôt et envoie des notifications
        Cette méthode devrait être appelée périodiquement (ex: via Celery beat)
        """
        from datetime import timedelta

        expiry_threshold = timezone.now() + timedelta(days=7)

        expiring_credentials = VerifiableCredential.objects.filter(
            status='active',
            expires_at__lte=expiry_threshold,
            expires_at__gt=timezone.now()
        )

        for credential in expiring_credentials:
            notification_exists = Notification.objects.filter(
                user=credential.holder.user,
                notification_type='expiration',
                related_credential=credential
            ).exists()

            if not notification_exists:
                NotificationService.notify_expiration(credential)
