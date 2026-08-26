"""
Service d'analytics pour le tableau de bord admin
Statistiques d'utilisation, tendances, métriques de performance
"""
from django.db.models import Count, Avg, Sum
from django.utils import timezone
from datetime import timedelta
from apps.accounts.models import CustomUser
from apps.ssi.models import DID, VerifiableCredential, SelectivePresentation, Schema
from .models import AnalyticsMetric, SystemStats


class AnalyticsService:
    """Service d'analytics"""
    
    @staticmethod
    def get_user_statistics():
        """Statistiques des utilisateurs"""
        total_users = CustomUser.objects.count()
        active_users = CustomUser.objects.filter(is_active=True).count()
        
        # Par type d'utilisateur
        by_type = CustomUser.objects.values('user_type').annotate(
            count=Count('id')
        )
        by_type_dict = {item['user_type']: item['count'] for item in by_type}
        
        # Par statut trust anchor
        trust_anchors = CustomUser.objects.filter(is_trust_anchor=True).count()
        
        return {
            'total': total_users,
            'active': active_users,
            'inactive': total_users - active_users,
            'by_type': by_type_dict,
            'trust_anchors': trust_anchors
        }
    
    @staticmethod
    def get_did_statistics():
        """Statistiques des DIDs"""
        total_dids = DID.objects.count()
        active_dids = DID.objects.filter(status='active').count()
        deactivated_dids = DID.objects.filter(status='deactivated').count()
        
        return {
            'total': total_dids,
            'active': active_dids,
            'deactivated': deactivated_dids
        }
    
    @staticmethod
    def get_credential_statistics():
        """Statistiques des credentials"""
        total_credentials = VerifiableCredential.objects.count()
        active_credentials = VerifiableCredential.objects.filter(status='active').count()
        revoked_credentials = VerifiableCredential.objects.filter(status='revoked').count()
        expired_credentials = VerifiableCredential.objects.filter(status='expired').count()
        
        # Par schéma
        by_schema = VerifiableCredential.objects.values('schema__name').annotate(
            count=Count('id')
        )
        by_schema_dict = {item['schema__name']: item['count'] for item in by_schema}
        
        return {
            'total': total_credentials,
            'active': active_credentials,
            'revoked': revoked_credentials,
            'expired': expired_credentials,
            'by_schema': by_schema_dict
        }
    
    @staticmethod
    def get_presentation_statistics():
        """Statistiques des présentations"""
        total_presentations = SelectivePresentation.objects.count()
        verified_presentations = SelectivePresentation.objects.filter(verified=True).count()
        failed_presentations = SelectivePresentation.objects.filter(verified=False).count()
        
        return {
            'total': total_presentations,
            'verified': verified_presentations,
            'failed': failed_presentations
        }
    
    @staticmethod
    def get_usage_trends(days=30):
        """Tendances d'utilisation sur N jours"""
        start_date = timezone.now() - timedelta(days=days)
        
        # Nouveaux utilisateurs par jour
        new_users = CustomUser.objects.filter(
            date_joined__gte=start_date
        ).extra(
            {'date': 'date(date_joined)'}
        ).values('date').annotate(
            count=Count('id')
        ).order_by('date')
        
        # Credentials émis par jour
        credentials_issued = VerifiableCredential.objects.filter(
            issued_at__gte=start_date
        ).extra(
            {'date': 'date(issued_at)'}
        ).values('date').annotate(
            count=Count('id')
        ).order_by('date')
        
        # Présentations par jour
        presentations = SelectivePresentation.objects.filter(
            created_at__gte=start_date
        ).extra(
            {'date': 'date(created_at)'}
        ).values('date').annotate(
            count=Count('id')
        ).order_by('date')
        
        return {
            'new_users': list(new_users),
            'credentials_issued': list(credentials_issued),
            'presentations': list(presentations)
        }
    
    @staticmethod
    def get_performance_metrics():
        """Métriques de performance"""
        # Temps moyen de vérification (simulé)
        # Taux de succès des vérifications
        total_presentations = SelectivePresentation.objects.count()
        verified_count = SelectivePresentation.objects.filter(verified=True).count()
        
        success_rate = (verified_count / total_presentations * 100) if total_presentations > 0 else 0
        
        return {
            'verification_success_rate': round(success_rate, 2),
            'total_presentations': total_presentations,
            'verified_presentations': verified_count
        }
    
    @staticmethod
    def record_metric(metric_name, metric_value, metric_type='count', dimension=''):
        """
        Enregistre une métrique analytics
        """
        return AnalyticsMetric.objects.create(
            metric_name=metric_name,
            metric_value=metric_value,
            metric_type=metric_type,
            dimension=dimension
        )
    
    @staticmethod
    def collect_all_metrics():
        """
        Collecte toutes les métriques et les enregistre
        À appeler périodiquement (ex: toutes les heures)
        """
        # Statistiques utilisateurs
        user_stats = AnalyticsService.get_user_statistics()
        AnalyticsService.record_metric('total_users', user_stats['total'], 'count')
        AnalyticsService.record_metric('active_users', user_stats['active'], 'count')
        AnalyticsService.record_metric('inactive_users', user_stats['inactive'], 'count')
        
        for user_type, count in user_stats['by_type'].items():
            AnalyticsService.record_metric(f'users_{user_type}', count, 'count', user_type)
        
        # Statistiques DIDs
        did_stats = AnalyticsService.get_did_statistics()
        AnalyticsService.record_metric('total_dids', did_stats['total'], 'count')
        AnalyticsService.record_metric('active_dids', did_stats['active'], 'count')
        AnalyticsService.record_metric('deactivated_dids', did_stats['deactivated'], 'count')
        
        # Statistiques credentials
        cred_stats = AnalyticsService.get_credential_statistics()
        AnalyticsService.record_metric('total_credentials', cred_stats['total'], 'count')
        AnalyticsService.record_metric('active_credentials', cred_stats['active'], 'count')
        AnalyticsService.record_metric('revoked_credentials', cred_stats['revoked'], 'count')
        AnalyticsService.record_metric('expired_credentials', cred_stats['expired'], 'count')
        
        # Statistiques présentations
        pres_stats = AnalyticsService.get_presentation_statistics()
        AnalyticsService.record_metric('total_presentations', pres_stats['total'], 'count')
        AnalyticsService.record_metric('verified_presentations', pres_stats['verified'], 'count')
        AnalyticsService.record_metric('failed_presentations', pres_stats['failed'], 'count')
        
        # Métriques de performance
        perf_metrics = AnalyticsService.get_performance_metrics()
        AnalyticsService.record_metric('verification_success_rate', perf_metrics['verification_success_rate'], 'percentage')
    
    @staticmethod
    def get_metrics_history(metric_name, days=30):
        """
        Récupère l'historique d'une métrique sur N jours
        """
        start_date = timezone.now() - timedelta(days=days)
        
        metrics = AnalyticsMetric.objects.filter(
            metric_name=metric_name,
            recorded_at__gte=start_date
        ).order_by('recorded_at')
        
        return list(metrics)
    
    @staticmethod
    def get_dashboard_data():
        """
        Récupère toutes les données pour le tableau de bord
        """
        return {
            'user_stats': AnalyticsService.get_user_statistics(),
            'did_stats': AnalyticsService.get_did_statistics(),
            'credential_stats': AnalyticsService.get_credential_statistics(),
            'presentation_stats': AnalyticsService.get_presentation_statistics(),
            'usage_trends': AnalyticsService.get_usage_trends(days=30),
            'performance_metrics': AnalyticsService.get_performance_metrics()
        }
