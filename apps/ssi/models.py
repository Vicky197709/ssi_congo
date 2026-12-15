"""
SSI Models - DID, Schema, VerifiableCredential, SelectivePresentation, etc.
"""
import uuid
from django.db import models
from django.utils import timezone
from django.core.exceptions import ValidationError


class CredentialFolder(models.Model):
    """
    Dossier pour organiser les credentials du holder
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    
    # Relation avec le holder
    holder = models.ForeignKey(
        'ssi.DID',
        on_delete=models.CASCADE,
        related_name='credential_folders'
    )
    
    # Métadonnées
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"Folder {self.name} for {self.holder.did}"


class DID(models.Model):
    """
    DID conforme W3C DID Core
    Généré à partir de la clé publique uniquement (non-corrélable)
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # DID (format: did:ssi:base58:z<multihash>)
    did = models.CharField(max_length=255, unique=True, db_index=True)
    
    # DID Document complet (W3C)
    did_document = models.JSONField()
    
    # Clés cryptographiques
    public_key = models.TextField()  # PEM
    private_key_encrypted = models.TextField()  # Chiffré avec AES-256-GCM
    
    # Relations
    user = models.OneToOneField(
        'accounts.CustomUser',
        on_delete=models.CASCADE,
        related_name='did'
    )
    
    # Métadonnées
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_active = models.BooleanField(default=True)
    last_used = models.DateTimeField(null=True, blank=True)
    
    # Méthodes
    def get_private_key(self, passphrase: str) -> str:
        """Déchiffre la clé privée avec la passphrase"""
        from .crypto import SSICrypto
        return SSICrypto.decrypt_private_key(self.private_key_encrypted, passphrase)
    
    def sign(self, data: dict, passphrase: str) -> str:
        """Signe des données avec la clé privée déchiffrée"""
        from .crypto import SSICrypto
        private_key = self.get_private_key(passphrase)
        return SSICrypto.sign_data(private_key, data)
    
    def verify(self, data: dict, signature: str) -> bool:
        """Vérifie une signature avec la clé publique"""
        from .crypto import SSICrypto
        return SSICrypto.verify_signature(self.public_key, data, signature)
    
    def resolve(self) -> dict:
        """Retourne le DID Document (conforme W3C)"""
        return self.did_document
    
    @property
    def short(self) -> str:
        """DID abrégé, pour les emplacements étroits (cartes, badges)."""
        value = self.did or ''
        if len(value) <= 34:
            return value
        return f"{value[:20]}…{value[-8:]}"

    def __str__(self):
        return self.did


class Schema(models.Model):
    """Schéma de credential (définition des attributs)"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    name = models.CharField(max_length=100)
    version = models.CharField(max_length=20, default='1.0')
    description = models.TextField(blank=True)
    attributes = models.JSONField()  # Liste des attributs: ["name", "date_of_birth", ...]
    
    issuer = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='schemas')
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_active = models.BooleanField(default=True)
    
    class Meta:
        unique_together = ['name', 'version']
    
    def __str__(self):
        return f"{self.name} v{self.version}"


class VerifiableCredential(models.Model):
    """
    Credential conforme W3C Verifiable Credentials
    Supporte la divulgation sélective (SD-JWT)
    """
    STATUS_CHOICES = [
        ('active', 'Actif'),
        ('revoked', 'Révoqué'),
        ('expired', 'Expiré'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Données du credential (format JSON-LD complet)
    credential_data = models.JSONField()  # VC complet avec @context, type, proof
    
    # Métadonnées pour indexation
    schema = models.ForeignKey(Schema, on_delete=models.CASCADE)
    issuer = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='issued_vcs')
    holder = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='held_vcs')
    
    # Statut
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='active')
    revocation_reason = models.TextField(blank=True, null=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(DID, on_delete=models.SET_NULL, null=True, related_name='revoked_vcs')
    
    # Dates
    issued_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    
    # Organisation (dossiers et tags)
    folder = models.ForeignKey(
        CredentialFolder,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='credentials'
    )
    tags = models.JSONField(default=list, blank=True)  # Liste de tags: ["important", "expire bientôt"]
    
    # Méthodes
    def is_valid(self) -> bool:
        if self.status != 'active':
            return False
        if timezone.now() > self.expires_at:
            self.status = 'expired'
            self.save()
            return False
        return True
    
    def get_credential_subject(self) -> dict:
        return self.credential_data.get('credentialSubject', {})
    
    def get_revealed_claims(self, attributes_to_reveal: list) -> dict:
        """Récupère les attributs à révéler pour une présentation sélective"""
        claims = self.get_credential_subject().get('claims', {})
        return {
            key: claims[key] for key in attributes_to_reveal
            if key in claims
        }
    
    @property
    def is_revoked(self) -> bool:
        return self.status == 'revoked'
    
    @property
    def is_expired(self) -> bool:
        return self.status == 'expired' or timezone.now() > self.expires_at
    
    @property
    def issuer_name(self) -> str:
        """Retourne le nom de l'émetteur depuis le credential_data"""
        issuer_data = self.credential_data.get('issuer')
        if isinstance(issuer_data, dict):
            return issuer_data.get('name', str(self.issuer))
        return str(self.issuer)
    
    @property
    def schema_name(self) -> str:
        """Retourne le nom du schéma"""
        return self.schema.name if self.schema else 'Inconnu'
    
    @property
    def holder_name(self) -> str:
        """Retourne le nom du titulaire depuis les claims du credential.
        Essaie full_name, name, puis le DID comme fallback."""
        claims = self.get_credential_subject().get('claims', {}) or {}
        for key in ('full_name', 'nom_complet', 'name', 'nom', 'holder_name', 'display_name'):
            claim = claims.get(key)
            if isinstance(claim, dict) and claim.get('value'):
                return str(claim['value'])
            if isinstance(claim, str) and claim:
                return claim
            if claim is not None:
                return str(claim)
        return str(self.holder)
    
    @property
    def document_number(self) -> str:
        """Retourne le numéro de document depuis le credential_data"""
        subject_data = self.credential_data.get('credentialSubject') or {}
        if isinstance(subject_data, dict):
            if subject_data.get('documentNumber'):
                return str(subject_data['documentNumber'])
            claims = subject_data.get('claims') or {}
            for key in ('numero_national', 'numero_passeport', 'numero_identite',
                        'reference_contrat', 'document_number', 'national_id'):
                claim = claims.get(key)
                value = claim.get('value') if isinstance(claim, dict) else claim
                if value:
                    return str(value)
        return 'N/A'
    
    @property
    def issuance_date(self):
        """Retourne la date d'émission"""
        return self.issued_at
    
    @property
    def expiry_date(self):
        """Retourne la date d'expiration"""
        return self.expires_at
    
    @property
    def did(self) -> str:
        """Retourne le DID du credential"""
        credential_id = self.credential_data.get('id')
        if isinstance(credential_id, str):
            return credential_id
        return str(self.id)
    
    def verify_signature(self) -> bool:
        """Vérifie la signature complète du credential"""
        from .crypto import SSICrypto
        vc_data = self.credential_data.copy()
        signature = vc_data.pop('proof', {}).get('signatureValue', '')
        return SSICrypto.verify_signature(self.issuer.public_key, vc_data, signature)
    
    def __str__(self):
        return f"VC {self.id} for {self.holder.did}"


class SelectivePresentation(models.Model):
    """
    Présentation avec divulgation sélective (SD-JWT)
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Données de la présentation
    presentation_data = models.JSONField()
    
    # Relations
    holder = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='presentations')
    credentials = models.ManyToManyField(VerifiableCredential)
    verifier = models.ForeignKey(
        DID,
        on_delete=models.SET_NULL,
        null=True,
        related_name='verified_presentations'
    )
    
    # Résultat de vérification
    verified = models.BooleanField(default=False)
    verified_at = models.DateTimeField(null=True, blank=True)
    verification_details = models.JSONField(null=True, blank=True)
    
    # Métadonnées
    created_at = models.DateTimeField(auto_now_add=True)
    purpose = models.TextField(blank=True)
    
    # Méthodes
    def verify(self) -> dict:
        """
        Vérifie la présentation complète avec SD-JWT
        Retourne: {'valid': bool, 'reason': str, 'details': dict}
        """
        from .services import PresentationManager
        return PresentationManager.verify_presentation(str(self.id))
    
    def __str__(self):
        return f"Presentation {self.id} by {self.holder.did}"


class PresentationRequest(models.Model):
    STATUS_CHOICES = [
        ('pending', 'En attente'),
        ('accepted', 'Acceptée'),
        ('rejected', 'Rejetée'),
        ('fulfilled', 'Satisfaite'),
        ('expired', 'Expirée'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    verifier = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='presentation_requests')
    target_holder = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='presentation_requests_received')
    
    schema_requirements = models.JSONField()  # {schema_id: [attributes]}
    purpose = models.TextField()
    
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    
    presentation = models.OneToOneField(
        SelectivePresentation,
        on_delete=models.SET_NULL,
        null=True,
        related_name='presentation_request'
    )
    
    def is_valid(self) -> bool:
        """Vérifie si la demande est encore valide"""
        return self.status == 'pending' and timezone.now() < self.expires_at
    
    def __str__(self):
        return f"PresentationRequest {self.id} by {self.verifier.did}"


class CredentialRequest(models.Model):
    """
    Demande de credential par un holder
    Le holder demande à un issuer d'émettre un credential
    """
    STATUS_CHOICES = [
        ('pending', 'En attente'),
        ('approved', 'Approuvé'),
        ('rejected', 'Rejeté'),
        ('expired', 'Expiré'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Relations
    holder = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='credential_requests')
    issuer = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='credential_requests_received')
    schema = models.ForeignKey(Schema, on_delete=models.CASCADE)
    
    # Données de la demande
    requested_data = models.JSONField()  # Données fournies par le holder
    purpose = models.TextField(blank=True)
    
    # Statut
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    rejection_reason = models.TextField(blank=True, null=True)
    
    # Dates
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    reviewed_at = models.DateTimeField(null=True, blank=True)
    
    # Credential émis (si approuvé)
    issued_credential = models.OneToOneField(
        VerifiableCredential,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='credential_request'
    )
    
    def is_valid(self) -> bool:
        """Vérifie si la demande est encore valide"""
        return self.status == 'pending' and timezone.now() < self.expires_at
    
    def __str__(self):
        return f"CredentialRequest {self.id} by {self.holder.did}"


class RevocationRegistry(models.Model):
    """
    Registre de révocation immuable
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    credential = models.OneToOneField(
        VerifiableCredential,
        on_delete=models.CASCADE,
        related_name='revocation_entry'
    )
    
    revoked_at = models.DateTimeField(auto_now_add=True)
    revoked_by = models.ForeignKey(DID, on_delete=models.CASCADE, related_name='revocations')
    reason = models.TextField(blank=True, null=True)
    
    # Preuve cryptographique de la révocation
    revocation_proof = models.TextField()
    
    def __str__(self):
        return f"Revocation of {self.credential.id}"


class AuditLog(models.Model):
    """
    Journal d'audit complet avec haute précision
    """
    ACTION_CHOICES = [
        # Authentification
        ('LOGIN_APPLICATIVE', 'Connexion applicative (OTP)'),
        ('LOGIN_SSI', 'Déverrouillage wallet (passphrase)'),
        ('LOGOUT', 'Déconnexion'),
        ('FAILED_OTP', 'Échec OTP'),
        ('FAILED_PASSPHRASE', 'Échec passphrase'),
        ('WALLET_UNLOCK', 'Wallet déverrouillé'),
        ('WALLET_UNLOCK_FAILED', 'Échec déverrouillage wallet'),
        ('USER_REGISTRATION', 'Inscription utilisateur'),
        
        # SSI
        ('CREATE_DID', 'Création DID'),
        ('UPDATE_DID', 'Mise à jour DID'),
        ('CREATE_SCHEMA', 'Création schéma'),
        ('ISSUE_VC', 'Émission Verifiable Credential'),
        ('REVOKE_VC', 'Révocation Verifiable Credential'),
        ('DELETE_CREDENTIAL', 'Suppression credential (wallet)'),
        ('VERIFY_CREDENTIAL', 'Vérification credential (verifier)'),
        ('CREDENTIAL_REQUEST', 'Demande de credential (holder)'),
        ('CREATE_PRESENTATION', 'Création présentation sélective'),
        ('VERIFY_PRESENTATION', 'Vérification présentation'),
        ('REQUEST_PRESENTATION', 'Demande présentation'),
        ('FAILED_VERIFICATION', 'Échec vérification'),
        
        # Admin
        ('ADMIN_ACTIVATE_USER', 'Activation utilisateur'),
        ('ADMIN_DEACTIVATE_USER', 'Désactivation utilisateur'),
        ('ADMIN_EDIT_USER', 'Modification utilisateur'),
        ('ADMIN_DELETE_USER', 'Suppression utilisateur'),
        ('ADMIN_VALIDATE_ISSUER', 'Validation Issuer (trust anchor)'),
        ('ADMIN_VALIDATE_VERIFIER', 'Validation Verifier (trust anchor)'),
        ('ADMIN_APPROVE_TRUST_ANCHOR', 'Approbation trust anchor'),
        ('ADMIN_REJECT_TRUST_ANCHOR', 'Rejet trust anchor'),
        ('ADMIN_REVOKE_TRUST', 'Révocation trust anchor'),
        ('ADMIN_CREATE_SECURITY_ALERT', 'Création alerte sécurité'),
        ('ADMIN_CLEAR_LOGS', 'Purge des logs'),
        ('ADMIN_VIEW_AUDIT', 'Consultation audits'),
        ('ADMIN_SUPERVISION', 'Supervision système'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    user = models.ForeignKey(
        'accounts.CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='audit_logs'
    )
    action = models.CharField(max_length=50, choices=ACTION_CHOICES, db_index=True)
    details = models.TextField()
    
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    session_id = models.CharField(max_length=100, blank=True, null=True)
    
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    
    ACTION_ICONS = {
        'LOGIN_APPLICATIVE': 'box-arrow-in-right',
        'LOGIN_SSI': 'unlock',
        'LOGOUT': 'box-arrow-right',
        'FAILED_OTP': 'exclamation-triangle',
        'FAILED_PASSPHRASE': 'exclamation-triangle',
        'WALLET_UNLOCK': 'unlock',
        'WALLET_UNLOCK_FAILED': 'exclamation-triangle',
        'USER_REGISTRATION': 'person-plus',
        'CREATE_DID': 'fingerprint',
        'UPDATE_DID': 'pencil-square',
        'CREATE_SCHEMA': 'diagram-3',
        'ISSUE_VC': 'file-earmark-check',
        'REVOKE_VC': 'slash-circle',
        'DELETE_CREDENTIAL': 'trash',
        'VERIFY_CREDENTIAL': 'patch-check',
        'CREDENTIAL_REQUEST': 'envelope-paper',
        'CREATE_PRESENTATION': 'send',
        'VERIFY_PRESENTATION': 'patch-check',
        'REQUEST_PRESENTATION': 'inbox',
        'FAILED_VERIFICATION': 'shield-x',
    }

    @property
    def action_icon(self) -> str:
        """Icône Bootstrap de l'action, pour les fils d'activité."""
        if self.action in self.ACTION_ICONS:
            return self.ACTION_ICONS[self.action]
        if self.action.startswith('ADMIN_'):
            return 'shield-lock'
        return 'activity'

    @property
    def action_tone(self) -> str:
        """Teinte de l'icône : danger, warning, success, info, brand, neutral."""
        if self.action.startswith('FAILED') or self.action in ('REVOKE_VC', 'DELETE_CREDENTIAL'):
            return 'danger'
        if self.action.startswith('ADMIN_'):
            return 'warning'
        if self.action.startswith(('LOGIN', 'WALLET_UNLOCK')) or self.action in (
            'VERIFY_CREDENTIAL', 'VERIFY_PRESENTATION', 'USER_REGISTRATION',
        ):
            return 'success'
        if self.action in ('CREDENTIAL_REQUEST', 'REQUEST_PRESENTATION', 'CREATE_PRESENTATION'):
            return 'info'
        if self.action in ('CREATE_DID', 'UPDATE_DID', 'ISSUE_VC', 'CREATE_SCHEMA'):
            return 'brand'
        return 'neutral'

    @classmethod
    def log(cls, user, action, details, request=None):
        return cls.objects.create(
            user=user,
            action=action,
            details=details,
            ip_address=request.META.get('REMOTE_ADDR') if request else None,
            user_agent=request.META.get('HTTP_USER_AGENT', '') if request else '',
            session_id=request.session.session_key if request else ''
        )
    
    def __str__(self):
        return f"{self.action} by {self.user} at {self.timestamp}"


class Notification(models.Model):
    """Notification push pour les utilisateurs"""
    NOTIFICATION_TYPES = [
        ('credential', 'Nouveau Credential'),
        ('revocation', 'Révocation'),
        ('expiration', 'Expiration'),
        ('presentation', 'Présentation'),
        ('system', 'Système'),
        ('security', 'Sécurité'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey('accounts.CustomUser', on_delete=models.CASCADE, related_name='notifications')
    title = models.CharField(max_length=255)
    message = models.TextField()
    notification_type = models.CharField(max_length=50, choices=NOTIFICATION_TYPES, default='system')
    
    # Relation optionnelle avec un credential
    related_credential = models.ForeignKey(
        'VerifiableCredential',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='notifications'
    )
    
    # Statut
    is_read = models.BooleanField(default=False)
    read_at = models.DateTimeField(null=True, blank=True)
    
    # Métadonnées
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    action_url = models.CharField(max_length=255, blank=True, help_text="URL vers laquelle rediriger l'utilisateur")
    
    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Notification'
        verbose_name_plural = 'Notifications'
    
    def mark_as_read(self):
        """Marque la notification comme lue"""
        self.is_read = True
        self.read_at = timezone.now()
        self.save()
    
    def __str__(self):
        return f"{self.title} - {self.user.username}"


class AnalyticsMetric(models.Model):
    """Métrique analytics pour le tableau de bord admin"""
    METRIC_TYPES = [
        ('count', 'Comptage'),
        ('percentage', 'Pourcentage'),
        ('average', 'Moyenne'),
        ('sum', 'Somme'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    metric_name = models.CharField(max_length=100, db_index=True)
    metric_value = models.FloatField()
    metric_type = models.CharField(max_length=50, choices=METRIC_TYPES, default='count')
    dimension = models.CharField(max_length=50, blank=True, help_text="Pour filtrer (ex: user_type)")
    recorded_at = models.DateTimeField(auto_now_add=True, db_index=True)
    
    class Meta:
        ordering = ['-recorded_at']
        verbose_name = 'Métrique Analytics'
        verbose_name_plural = 'Métriques Analytics'
        indexes = [
            models.Index(fields=['metric_name', '-recorded_at']),
            models.Index(fields=['dimension', '-recorded_at']),
        ]
    
    def __str__(self):
        return f"{self.metric_name}: {self.metric_value} ({self.recorded_at})"
