"""
Services pour le dashboard admin
Statistiques, audits, alertes
"""
from django.utils import timezone
from django.db.models import Count, Q
from django.contrib.auth import get_user_model
from apps.ssi.models import DID, VerifiableCredential, SelectivePresentation, AuditLog
from .models import SystemStats, SecurityAlert

CustomUser = get_user_model()


class AdminService:
    """Service pour la supervision admin"""
    
    @staticmethod
    def get_system_stats() -> dict:
        """Récupère les statistiques système actuelles"""
        from apps.ssi.models import Schema
        from django.db.models import Count
        from django.utils import timezone
        from datetime import timedelta
        
        stats = {
            'total_users': CustomUser.objects.count(),
            'active_users': CustomUser.objects.filter(is_active=True).count(),
            'total_dids': DID.objects.count(),
            'total_credentials': VerifiableCredential.objects.count(),
            'active_credentials': VerifiableCredential.objects.filter(status='active').count(),
            'revoked_credentials': VerifiableCredential.objects.filter(status='revoked').count(),
            'total_presentations': SelectivePresentation.objects.count(),
            'total_schemas': Schema.objects.count(),
        }
        
        # Évolution des credentials sur les 7 derniers jours
        credential_evolution = []
        for i in range(7, 0, -1):
            date = timezone.now() - timedelta(days=i)
            count = VerifiableCredential.objects.filter(issued_at__date=date.date()).count()
            credential_evolution.append(count)
        stats['credential_evolution'] = credential_evolution
        
        # Enregistrer les stats (seulement les champs qui existent dans le modèle)
        SystemStats.objects.create(
            total_users=stats['total_users'],
            active_users=stats['active_users'],
            total_dids=stats['total_dids'],
            total_credentials=stats['total_credentials'],
            active_credentials=stats['active_credentials'],
            revoked_credentials=stats['revoked_credentials'],
            total_presentations=stats['total_presentations'],
        )
        
        return stats
    
    @staticmethod
    def get_user_stats() -> dict:
        """Statistiques par type d'utilisateur"""
        return {
            'admins': CustomUser.objects.filter(Q(user_type='admin') | Q(is_superuser=True)).distinct().count(),
            'holders': CustomUser.objects.filter(user_type='holder').count(),
            'issuers': CustomUser.objects.filter(user_type='issuer').count(),
            'verifiers': CustomUser.objects.filter(user_type='verifier').count(),
            'trust_anchors': CustomUser.objects.filter(is_trust_anchor=True).count(),
            'pending_validations': CustomUser.objects.filter(
                is_trust_anchor=False, is_active=True, user_type__in=['issuer', 'verifier']
            ).count(),
        }
    
    @staticmethod
    def get_recent_activity(limit: int = 50) -> list:
        """Activité récente du système"""
        activities = []
        audit_logs = AuditLog.objects.order_by('-timestamp')[:limit]
        
        for log in audit_logs:
            # Déterminer l'icône selon l'action
            icon_map = {
                'create': 'plus-circle',
                'update': 'pencil',
                'delete': 'trash',
                'verify': 'check-circle',
                'revoke': 'x-circle',
                'issue': 'file-earmark-plus',
                'present': 'share',
                'login': 'box-arrow-in-right',
                'logout': 'box-arrow-right',
            }
            icon = icon_map.get(log.action.split('_')[0].lower(), 'activity')
            
            activities.append({
                'action': f"{log.action} - {log.user.username if log.user else 'System'}",
                'timestamp': log.timestamp,
                'icon': icon,
                'details': log.details
            })
        
        return activities
    
    @staticmethod
    def get_audit_logs(filters: dict = None) -> list:
        """
        Récupère les logs d'audit avec filtres
        filters: {'action': str, 'user_id': str, 'date_from': datetime, 'date_to': datetime}
        """
        logs = AuditLog.objects.all()
        
        if filters:
            if 'action' in filters:
                logs = logs.filter(action=filters['action'])
            if 'user_id' in filters:
                logs = logs.filter(user_id=filters['user_id'])
            if 'date_from' in filters:
                logs = logs.filter(timestamp__gte=filters['date_from'])
            if 'date_to' in filters:
                logs = logs.filter(timestamp__lte=filters['date_to'])
        
        return logs.order_by('-timestamp')
    
    @staticmethod
    def create_security_alert(title: str, description: str, severity: str, user=None) -> SecurityAlert:
        """Crée une alerte de sécurité"""
        return SecurityAlert.objects.create(
            title=title,
            description=description,
            severity=severity,
            user=user
        )
    
    @staticmethod
    def get_security_alerts(status: str = None) -> list:
        """Récupère les alertes de sécurité"""
        alerts = SecurityAlert.objects.all()
        if status:
            alerts = alerts.filter(status=status)
        return alerts.order_by('-created_at')
