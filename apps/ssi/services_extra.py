"""
Services supplémentaires pour l'application SSI
Notifications, alertes, et autres fonctionnalités auxiliaires
"""
from django.utils import timezone
from apps.ssi.models import Notification, AuditLog
from apps.ssi.services_push import PushNotificationService


class NotificationService:
    """Service pour la gestion des notifications"""
    
    @staticmethod
    def notify_credential_requested(credential_request):
        """
        Notifie l'issuer d'une nouvelle demande de credential
        """
        if credential_request.issuer and hasattr(credential_request.issuer, 'user'):
            Notification.objects.create(
                user=credential_request.issuer.user,
                type='CREDENTIAL_REQUEST',
                message=f'Nouvelle demande de credential: {credential_request.schema.name} de la part de {credential_request.holder.did|slice:":20"}...',
                link=f'/ssi/requests-received/',
                read=False
            )
            # Envoyer notification push
            PushNotificationService.notify_credential_requested(credential_request)
    
    @staticmethod
    def notify_credential_issued(credential):
        """
        Notifie le holder qu'un credential a été émis
        """
        if credential.holder and hasattr(credential.holder, 'user'):
            Notification.objects.create(
                user=credential.holder.user,
                type='CREDENTIAL_RECEIVED',
                message=f'Vous avez reçu un nouveau credential: {credential.schema.name}',
                link=f'/ssi/credential/{credential.id}/',
                read=False
            )
            # Envoyer notification push
            PushNotificationService.send_push_notification(
                user=credential.holder.user,
                title="Nouveau Credential Reçu",
                message=f"Vous avez reçu un nouveau credential: {credential.schema.name}",
                notification_type='credential',
                link=f'/ssi/credential/{credential.id}/'
            )
    
    @staticmethod
    def notify_credential_revoked(credential, reason):
        """
        Notifie le holder qu'un credential a été révoqué
        """
        if credential.holder and hasattr(credential.holder, 'user'):
            Notification.objects.create(
                user=credential.holder.user,
                type='CREDENTIAL_REVOKED',
                message=f'Votre credential {credential.schema.name} a été révoqué. Raison: {reason}',
                link=f'/ssi/credential/{credential.id}/',
                read=False
            )
            # Envoyer notification push
            PushNotificationService.notify_credential_revoked(credential, reason)
    
    @staticmethod
    def notify_presentation_request(presentation_request):
        """
        Notifie le holder d'une demande de présentation
        """
        if presentation_request.target_holder and hasattr(presentation_request.target_holder, 'user'):
            Notification.objects.create(
                user=presentation_request.target_holder.user,
                type='PRESENTATION_REQUEST',
                message=f'{presentation_request.verifier.user.username if hasattr(presentation_request.verifier, "user") else "Un vérificateur"} demande une présentation: {presentation_request.purpose}',
                link=f'/ssi/presentation-request/{presentation_request.id}/respond/',
                read=False
            )
            # Envoyer notification push
            PushNotificationService.notify_presentation_request(presentation_request)
    
    @staticmethod
    def notify_presentation_received(presentation):
        """
        Notifie le verifier qu'une présentation a été reçue
        """
        if presentation.verifier and hasattr(presentation.verifier, 'user'):
            Notification.objects.create(
                user=presentation.verifier.user,
                type='PRESENTATION_RECEIVED',
                message=f'Présentation reçue de {presentation.holder.did|slice:":20"}...',
                link=f'/ssi/verify-presentation/{presentation.id}/',
                read=False
            )
            # Envoyer notification push
            PushNotificationService.notify_presentation_received(presentation)
    
    @staticmethod
    def notify_kyc_verified(kyc_record):
        """
        Notifie le holder que son KYC a été vérifié
        """
        if kyc_record.holder_did and hasattr(kyc_record.holder_did, 'user'):
            Notification.objects.create(
                user=kyc_record.holder_did.user,
                type='KYC_VERIFIED',
                message=f'Votre KYC a été vérifié avec succès',
                link=f'/financial/kyc/{kyc_record.id}/',
                read=False
            )
            # Envoyer notification push
            PushNotificationService.send_push_notification(
                user=kyc_record.holder_did.user,
                title="KYC Vérifié",
                message="Votre KYC a été vérifié avec succès",
                notification_type='system',
                link=f'/financial/kyc/{kyc_record.id}/'
            )
    
    @staticmethod
    def notify_loan_status(loan_request):
        """
        Notifie le holder du statut de sa demande de prêt
        """
        if loan_request.holder_did and hasattr(loan_request.holder_did, 'user'):
            status_text = {
                'approved': 'approuvée',
                'rejected': 'rejetée',
                'disbursed': 'décaissée',
                'repaid': 'remboursée'
            }.get(loan_request.status, loan_request.status)
            
            Notification.objects.create(
                user=loan_request.holder_did.user,
                type='LOAN_STATUS',
                message=f'Votre demande de prêt de {loan_request.amount} USD a été {status_text}',
                link=f'/financial/loan/{loan_request.id}/',
                read=False
            )
            # Envoyer notification push
            PushNotificationService.send_push_notification(
                user=loan_request.holder_did.user,
                title="Statut de Prêt",
                message=f'Votre demande de prêt de {loan_request.amount} USD a été {status_text}',
                notification_type='system',
                link=f'/financial/loan/{loan_request.id}/'
            )
