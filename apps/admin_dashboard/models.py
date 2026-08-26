"""
Admin dashboard models for supervision and audit
SystemStats, SecurityAlert
"""
import uuid
from django.db import models


class SystemStats(models.Model):
    """
    Statistiques système pour la supervision
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Compteurs
    total_users = models.IntegerField(default=0)
    active_users = models.IntegerField(default=0)
    total_dids = models.IntegerField(default=0)
    total_credentials = models.IntegerField(default=0)
    active_credentials = models.IntegerField(default=0)
    revoked_credentials = models.IntegerField(default=0)
    total_presentations = models.IntegerField(default=0)
    
    # Métadonnées
    recorded_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"Stats at {self.recorded_at}"


class SecurityAlert(models.Model):
    """
    Alertes de sécurité
    """
    SEVERITY_CHOICES = [
        ('low', 'Faible'),
        ('medium', 'Moyenne'),
        ('high', 'Élevée'),
        ('critical', 'Critique'),
    ]
    
    STATUS_CHOICES = [
        ('open', 'Ouverte'),
        ('investigating', 'En investigation'),
        ('resolved', 'Résolue'),
        ('closed', 'Fermée'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    title = models.CharField(max_length=200)
    description = models.TextField()
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='open')
    
    # Relation avec l'utilisateur concerné
    user = models.ForeignKey(
        'accounts.CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='security_alerts'
    )
    
    # Métadonnées
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    
    def __str__(self):
        return f"{self.title} ({self.severity})"


class AnalyticsMetric(models.Model):
    """
    Métrique analytics pour le tableau de bord
    """
    METRIC_TYPE_CHOICES = [
        ('count', 'Comptage'),
        ('percentage', 'Pourcentage'),
        ('average', 'Moyenne'),
        ('sum', 'Somme')
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    metric_name = models.CharField(max_length=100)
    metric_value = models.FloatField()
    metric_type = models.CharField(max_length=50, choices=METRIC_TYPE_CHOICES)
    dimension = models.CharField(max_length=50, blank=True)  # Pour filtrer (ex: user_type)
    
    # Métadonnées
    recorded_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        indexes = [
            models.Index(fields=['metric_name', 'recorded_at']),
            models.Index(fields=['dimension', 'recorded_at']),
        ]
    
    def __str__(self):
        return f"{self.metric_name}: {self.metric_value} ({self.metric_type})"
