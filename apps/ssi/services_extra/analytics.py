"""
Service d'analytics pour le tableau de bord admin
"""
from django.db.models import Count, Avg, Sum
from django.utils import timezone
from django.contrib.auth import get_user_model
from datetime import timedelta
from ..models import DID, VerifiableCredential, Schema, SelectivePresentation, AnalyticsMetric, AuditLog

CustomUser = get_user_model()


class AnalyticsService:
    """Service d'analytics pour le tableau de bord admin"""
    
    @staticmethod
    def get_user_statistics():
        """
        Statistiques des utilisateurs
        
        Returns:
            dict: Statistiques complètes des utilisateurs
        """
        total_users = CustomUser.objects.count()
        active_users = CustomUser.objects.filter(is_active=True).count()
        
        # Par type d'utilisateur
        by_type = CustomUser.objects.values('user_type').annotate(
            count=Count('id')
        )
        by_type_dict = dict((item['user_type'], item['count']) for item in by_type)
        
        # Trust anchors
        trust_anchors = CustomUser.objects.filter(is_trust_anchor=True).count()
        
        # Nouveaux utilisateurs aujourd'hui
        today = timezone.now().date()
        new_users_today = CustomUser.objects.filter(date_joined__date=today).count()
        
        # Nouveaux utilisateurs cette semaine
        week_ago = timezone.now() - timedelta(days=7)
        new_users_week = CustomUser.objects.filter(date_joined__gte=week_ago).count()
        
        return {
            'total': total_users,
            'active': active_users,
            'inactive': total_users - active_users,
            'by_type': by_type_dict,
            'trust_anchors': trust_anchors,
            'new_users_today': new_users_today,
            'new_users_week': new_users_week
        }
    
    @staticmethod
    def get_credential_statistics():
        """
        Statistiques des credentials
        
        Returns:
            dict: Statistiques complètes des credentials
        """
        total_credentials = VerifiableCredential.objects.count()
        active_credentials = VerifiableCredential.objects.filter(status='active').count()
        revoked_credentials = VerifiableCredential.objects.filter(status='revoked').count()
        expired_credentials = VerifiableCredential.objects.filter(status='expired').count()
        
        # Par schéma
        by_schema = VerifiableCredential.objects.values('schema__name').annotate(
            count=Count('id')
        )
        by_schema_dict = dict((item['schema__name'], item['count']) for item in by_schema)
        
        # Credentials émis cette semaine
        week_ago = timezone.now() - timedelta(days=7)
        credentials_issued_week = VerifiableCredential.objects.filter(
            created_at__gte=week_ago
        ).count()
        
        return {
            'total': total_credentials,
            'active': active_credentials,
            'revoked': revoked_credentials,
            'expired': expired_credentials,
            'by_schema': by_schema_dict,
            'credentials_issued_week': credentials_issued_week
        }
    
    @staticmethod
    def get_did_statistics():
        """
        Statistiques des DIDs
        
        Returns:
            dict: Statistiques complètes des DIDs
        """
        total_dids = DID.objects.count()
        active_dids = DID.objects.filter(is_active=True).count()
        
        # DIDs créés cette semaine
        week_ago = timezone.now() - timedelta(days=7)
        dids_created_week = DID.objects.filter(
            created_at__gte=week_ago
        ).count()
        
        return {
            'total': total_dids,
            'active': active_dids,
            'inactive': total_dids - active_dids,
            'dids_created_week': dids_created_week
        }
    
    @staticmethod
    def get_presentation_statistics():
        """
        Statistiques des présentations
        
        Returns:
            dict: Statistiques complètes des présentations
        """
        total_presentations = SelectivePresentation.objects.count()
        valid_presentations = SelectivePresentation.objects.filter(is_valid=True).count()
        
        # Présentations cette semaine
        week_ago = timezone.now() - timedelta(days=7)
        presentations_week = SelectivePresentation.objects.filter(
            created_at__gte=week_ago
        ).count()
        
        return {
            'total': total_presentations,
            'valid': valid_presentations,
            'invalid': total_presentations - valid_presentations,
            'presentations_week': presentations_week
        }
    
    @staticmethod
    def get_usage_trends(days=30):
        """
        Tendances d'utilisation sur N jours
        
        Args:
            days: Nombre de jours à analyser
        
        Returns:
            dict: Tendances d'utilisation
        """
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
            created_at__gte=start_date
        ).extra(
            {'date': 'date(created_at)'}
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
    def get_security_alerts():
        """
        Alertes de sécurité récentes
        
        Returns:
            dict: Alertes de sécurité
        """
        # Logs d'audit récents
        recent_logs = AuditLog.objects.filter(
            timestamp__gte=timezone.now() - timedelta(days=7)
        ).order_by('-timestamp')[:50]
        
        # Actions suspectes
        suspicious_actions = AuditLog.objects.filter(
            action__in=['failed_login', 'unauthorized_access', 'data_export'],
            timestamp__gte=timezone.now() - timedelta(days=7)
        ).count()
        
        return {
            'recent_logs': recent_logs,
            'suspicious_actions': suspicious_actions
        }
    
    @staticmethod
    def record_metric(metric_name, metric_value, metric_type='count', dimension=''):
        """
        Enregistre une métrique analytics
        
        Args:
            metric_name: Nom de la métrique
            metric_value: Valeur de la métrique
            metric_type: Type de métrique (count, percentage, average, sum)
            dimension: Dimension pour filtrer (ex: user_type)
        """
        AnalyticsMetric.objects.create(
            metric_name=metric_name,
            metric_value=metric_value,
            metric_type=metric_type,
            dimension=dimension
        )
    
    @staticmethod
    def get_metric_history(metric_name, days=30, dimension=''):
        """
        Historique d'une métrique
        
        Args:
            metric_name: Nom de la métrique
            days: Nombre de jours
            dimension: Dimension optionnelle
        
        Returns:
            QuerySet: Historique de la métrique
        """
        start_date = timezone.now() - timedelta(days=days)
        
        queryset = AnalyticsMetric.objects.filter(
            metric_name=metric_name,
            recorded_at__gte=start_date
        )
        
        if dimension:
            queryset = queryset.filter(dimension=dimension)
        
        return queryset.order_by('recorded_at')
    
    @staticmethod
    def collect_all_metrics():
        """
        Collecte toutes les métriques pour enregistrement périodique
        Cette méthode devrait être appelée périodiquement (ex: via Celery beat)
        """
        # Enregistrer les métriques d'utilisateurs
        user_stats = AnalyticsService.get_user_statistics()
        AnalyticsService.record_metric('total_users', user_stats['total'], 'count')
        AnalyticsService.record_metric('active_users', user_stats['active'], 'count')
        AnalyticsService.record_metric('new_users_today', user_stats['new_users_today'], 'count')
        
        # Enregistrer les métriques de credentials
        credential_stats = AnalyticsService.get_credential_statistics()
        AnalyticsService.record_metric('total_credentials', credential_stats['total'], 'count')
        AnalyticsService.record_metric('active_credentials', credential_stats['active'], 'count')
        AnalyticsService.record_metric('revoked_credentials', credential_stats['revoked'], 'count')
        
        # Enregistrer les métriques de DIDs
        did_stats = AnalyticsService.get_did_statistics()
        AnalyticsService.record_metric('total_dids', did_stats['total'], 'count')
        AnalyticsService.record_metric('active_dids', did_stats['active'], 'count')
        
        # Enregistrer les métriques de présentations
        presentation_stats = AnalyticsService.get_presentation_statistics()
        AnalyticsService.record_metric('total_presentations', presentation_stats['total'], 'count')
        AnalyticsService.record_metric('valid_presentations', presentation_stats['valid'], 'count')
