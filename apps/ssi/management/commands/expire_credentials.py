"""
Management command pour expirer automatiquement les credentials
À exécuter périodiquement (ex: via cron)
"""
from django.core.management.base import BaseCommand
from django.utils import timezone
from apps.ssi.models import VerifiableCredential, Notification
from apps.ssi.services_extra import NotificationService


class Command(BaseCommand):
    help = 'Expire automatically the credentials that have passed their expiration date'

    def handle(self, *args, **options):
        self.stdout.write('Starting automatic credential expiration...')
        
        # Récupérer les credentials actifs qui sont expirés
        now = timezone.now()
        expired_credentials = VerifiableCredential.objects.filter(
            status='active',
            expires_at__lt=now
        )
        
        count = expired_credentials.count()
        
        if count == 0:
            self.stdout.write(self.style.SUCCESS('No expired credentials found.'))
            return
        
        self.stdout.write(f'Found {count} expired credentials to process.')
        
        # Marquer les credentials comme expirés
        for credential in expired_credentials:
            credential.status = 'expired'
            credential.save()
            
            # Notifier le holder
            if credential.holder and hasattr(credential.holder, 'user'):
                Notification.objects.create(
                    user=credential.holder.user,
                    type='CREDENTIAL_EXPIRED',
                    message=f'Votre credential {credential.schema.name} a expiré',
                    link=f'/ssi/credential/{credential.id}/',
                    read=False
                )
            
            self.stdout.write(f'Expired credential: {credential.id} ({credential.schema.name})')
        
        self.stdout.write(self.style.SUCCESS(f'Successfully expired {count} credentials.'))
