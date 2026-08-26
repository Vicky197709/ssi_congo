"""
CustomUser model for application authentication (OTP-based)
Separated from SSI identity
"""
from django.contrib.auth.models import AbstractUser
from django.db import models


class CustomUser(AbstractUser):
    """
    Compte applicatif - SÉPARÉ de l'identité SSI
    """
    USER_TYPES = [
        ('admin', 'Administrateur'),
        ('holder', 'Détenteur'),
        ('issuer', 'Émetteur'),
        ('verifier', 'Vérificateur'),
    ]
    
    # Authentification applicative
    phone_number = models.CharField(max_length=20, unique=True)
    user_type = models.CharField(max_length=20, choices=USER_TYPES)
    
    # État du compte (géré par l'admin)
    is_active = models.BooleanField(default=False)  # Activé par admin
    is_trust_anchor = models.BooleanField(default=False)  # Validé comme Issuer/Verifier
    
    # OTP (applicatif uniquement)
    otp_secret = models.CharField(max_length=100, blank=True, null=True)
    otp_created_at = models.DateTimeField(null=True, blank=True)
    otp_attempts = models.IntegerField(default=0)
    otp_last_sent = models.DateTimeField(null=True, blank=True)
    
    # 2FA (Two-Factor Authentication)
    two_factor_enabled = models.BooleanField(default=False)
    two_factor_secret = models.CharField(max_length=100, blank=True, null=True)
    
    # Profil utilisateur
    bio = models.TextField(blank=True, null=True)
    
    # Notifications
    email_notifications = models.BooleanField(default=True)
    sms_notifications = models.BooleanField(default=False)
    credential_notifications = models.BooleanField(default=True)
    presentation_notifications = models.BooleanField(default=True)
    push_notifications = models.BooleanField(default=True)
    device_token = models.CharField(max_length=255, blank=True, null=True)  # Token pour notifications push
    
    # Confidentialité
    profile_visible = models.BooleanField(default=False)
    show_did = models.BooleanField(default=True)
    default_disclosure = models.CharField(max_length=20, default='standard', 
                                         choices=[('minimal', 'Minimal'), ('standard', 'Standard'), ('full', 'Complet')])
    
    # Préférences système
    language = models.CharField(max_length=5, default='fr')
    timezone = models.CharField(max_length=50, default='Africa/Kinshasa')
    theme = models.CharField(max_length=10, default='light', 
                           choices=[('light', 'Clair'), ('dark', 'Sombre'), ('auto', 'Automatique')])
    
    # Audit
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)
    last_activity = models.DateTimeField(auto_now=True)
    
    def can_issue_credentials(self) -> bool:
        """Vérifie si l'utilisateur peut émettre des credentials"""
        return self.is_trust_anchor and self.user_type == 'issuer' and self.is_active
    
    def can_verify_credentials(self) -> bool:
        """Vérifie si l'utilisateur peut vérifier des credentials"""
        return self.is_trust_anchor and self.user_type == 'verifier' and self.is_active
    
    def __str__(self):
        return f"{self.username} ({self.phone_number})"
