"""
Financial app models for inclusion financière
KYCRecord, LoanRequest, CreditScore
"""
import uuid
from django.db import models
from django.core.exceptions import ValidationError


class KYCRecord(models.Model):
    """
    Enregistrement KYC (Know Your Customer)
    Utilise les credentials SSI pour la vérification d'identité
    """
    STATUS_CHOICES = [
        ('pending', 'En attente'),
        ('verified', 'Vérifié'),
        ('rejected', 'Rejeté'),
        ('expired', 'Expiré'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Relation avec le DID du holder
    holder_did = models.ForeignKey(
        'ssi.DID',
        on_delete=models.CASCADE,
        related_name='kyc_records'
    )
    
    # Credentials utilisés pour la vérification
    credentials_used = models.ManyToManyField(
        'ssi.VerifiableCredential',
        related_name='kyc_records'
    )
    
    # Données KYC
    full_name = models.CharField(max_length=200)
    date_of_birth = models.DateField()
    national_id = models.CharField(max_length=50, unique=True)
    address = models.TextField()
    phone = models.CharField(max_length=20)
    email = models.EmailField()
    
    # Statut
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    verified_at = models.DateTimeField(null=True, blank=True)
    verified_by = models.ForeignKey(
        'accounts.CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='verified_kyc_records'
    )
    rejection_reason = models.TextField(blank=True, null=True)
    
    # Métadonnées
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    expires_at = models.DateTimeField()
    
    def __str__(self):
        return f"KYC for {self.holder_did.did} - {self.status}"
    
    def is_valid(self) -> bool:
        """Vérifie si le KYC est valide"""
        from django.utils import timezone
        return self.status == 'verified' and self.expires_at > timezone.now()


class LoanRequest(models.Model):
    """
    Demande de prêt
    Évaluée sur la base du score de crédit et des credentials SSI
    """
    STATUS_CHOICES = [
        ('pending', 'En attente'),
        ('approved', 'Approuvé'),
        ('rejected', 'Rejeté'),
        ('disbursed', 'Décaissé'),
        ('repaid', 'Remboursé'),
        ('defaulted', 'Défaut'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Relation avec le holder
    holder_did = models.ForeignKey(
        'ssi.DID',
        on_delete=models.CASCADE,
        related_name='loan_requests'
    )
    
    # Détails du prêt
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    purpose = models.TextField()
    duration_months = models.IntegerField()
    interest_rate = models.DecimalField(max_digits=5, decimal_places=2)
    
    # Score de crédit au moment de la demande
    credit_score = models.IntegerField(null=True, blank=True)
    
    # Statut
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    reviewed_by = models.ForeignKey(
        'accounts.CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='reviewed_loan_requests'
    )
    rejection_reason = models.TextField(blank=True, null=True)
    
    # Dates
    created_at = models.DateTimeField(auto_now_add=True)
    approved_at = models.DateTimeField(null=True, blank=True)
    disbursed_at = models.DateTimeField(null=True, blank=True)
    due_date = models.DateTimeField(null=True, blank=True)
    
    def __str__(self):
        return f"Loan {self.id} - {self.amount} USD for {self.holder_did.did}"


class CreditScore(models.Model):
    """
    Score de crédit
    Calculé sur la base des credentials, historique de remboursement, etc.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Relation avec le holder
    holder_did = models.OneToOneField(
        'ssi.DID',
        on_delete=models.CASCADE,
        related_name='credit_score'
    )
    
    # Score (0-1000)
    score = models.IntegerField()
    
    # Facteurs utilisés pour le calcul
    factors = models.JSONField(default=dict)  # {'payment_history': 0.3, 'kyc_status': 0.2, ...}
    
    # Métadonnées
    calculated_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def get_rating(self) -> str:
        """Retourne la notation du score"""
        if self.score >= 800:
            return 'Excellent'
        elif self.score >= 700:
            return 'Très bon'
        elif self.score >= 600:
            return 'Bon'
        elif self.score >= 500:
            return 'Moyen'
        else:
            return 'Faible'
    
    def __str__(self):
        return f"Credit Score for {self.holder_did.did}: {self.score} ({self.get_rating()})"


class Transaction(models.Model):
    """
    Transaction financière
    """
    TYPE_CHOICES = [
        ('disbursement', 'Décaissement'),
        ('repayment', 'Remboursement'),
        ('fee', 'Frais'),
    ]
    
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # Relation avec le prêt
    loan = models.ForeignKey(
        LoanRequest,
        on_delete=models.CASCADE,
        related_name='transactions'
    )
    
    # Détails
    transaction_type = models.CharField(max_length=20, choices=TYPE_CHOICES)
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    
    # Preuve de transaction (peut être liée à une présentation SSI)
    presentation = models.ForeignKey(
        'ssi.SelectivePresentation',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='transactions'
    )
    
    # Métadonnées
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"{self.transaction_type} of {self.amount} for loan {self.loan.id}"
