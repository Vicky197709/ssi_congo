"""
Management command pour collecter les métriques analytics
À exécuter périodiquement (ex: toutes les heures via cron)
"""
from django.core.management.base import BaseCommand
from apps.admin_dashboard.analytics_service import AnalyticsService


class Command(BaseCommand):
    help = 'Collecte toutes les métriques analytics pour le tableau de bord'

    def handle(self, *args, **options):
        self.stdout.write('Starting analytics collection...')
        
        try:
            # Collecter toutes les métriques
            AnalyticsService.collect_all_metrics()
            
            self.stdout.write(self.style.SUCCESS('Analytics metrics collected successfully.'))
        except Exception as e:
            self.stdout.write(self.style.ERROR(f'Error collecting analytics: {str(e)}'))
