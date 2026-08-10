"""
Services métier pour l'app financière
KYC, scoring, évaluation de crédit
"""
from datetime import datetime, timedelta
from django.utils import timezone
from django.db.models import Avg
from .models import KYCRecord, LoanRequest, CreditScore, Transaction


class KYCService:
    """Service pour la gestion KYC"""
    
    @staticmethod
    def create_kyc_record(
        holder_did,
        credentials_used,
        full_name: str,
        date_of_birth: str,
        national_id: str,
        address: str,
        phone: str,
        email: str
    ) -> KYCRecord:
        """Crée un enregistrement KYC"""
        from django.utils.dateparse import parse_date
        
        kyc = KYCRecord.objects.create(
            holder_did=holder_did,
            full_name=full_name,
            date_of_birth=parse_date(date_of_birth),
            national_id=national_id,
            address=address,
            phone=phone,
            email=email,
            expires_at=timezone.now() + timedelta(days=365)
        )
        
        # Associer les credentials
        for cred in credentials_used:
            kyc.credentials_used.add(cred)
        
        return kyc
    
    @staticmethod
    def verify_kyc(kyc_id: str, verified_by, status: str = 'verified', reason: str = None) -> KYCRecord:
        """Vérifie un enregistrement KYC"""
        try:
            kyc = KYCRecord.objects.get(id=kyc_id)
        except KYCRecord.DoesNotExist:
            raise ValueError("KYC record not found")
        
        kyc.status = status
        kyc.verified_at = timezone.now()
        kyc.verified_by = verified_by
        if reason:
            kyc.rejection_reason = reason
        kyc.save()
        
        return kyc


class CreditScoringService:
    """Service pour le scoring de crédit"""
    
    @staticmethod
    def calculate_credit_score(holder_did) -> CreditScore:
        """
        Calcule le score de crédit d'un holder
        Facteurs:
        - Statut KYC (30%)
        - Historique de remboursement (40%)
        - Âge du compte (10%)
        - Nombre de credentials (10%)
        - Stabilité (10%)
        """
        score = 0
        factors = {}
        
        # 1. Statut KYC (30%)
        try:
            kyc = holder_did.kyc_records.filter(status='verified', expires_at__gt=timezone.now()).first()
            if kyc:
                score += 300
                factors['kyc_status'] = 0.3
            else:
                factors['kyc_status'] = 0.0
        except:
            factors['kyc_status'] = 0.0
        
        # 2. Historique de remboursement (40%)
        loans = holder_did.loan_requests.all()
        if loans:
            repaid_loans = loans.filter(status='repaid').count()
            total_loans = loans.count()
            if total_loans > 0:
                repayment_ratio = repaid_loans / total_loans
                score += int(repayment_ratio * 400)
                factors['payment_history'] = 0.4
            else:
                factors['payment_history'] = 0.0
        else:
            factors['payment_history'] = 0.0
        
        # 3. Âge du compte (10%)
        account_age_days = (timezone.now() - holder_did.created_at).days
        if account_age_days >= 365:
            score += 100
            factors['account_age'] = 0.1
        elif account_age_days >= 180:
            score += 50
            factors['account_age'] = 0.05
        else:
            factors['account_age'] = 0.0
        
        # 4. Nombre de credentials (10%)
        credential_count = holder_did.held_vcs.filter(status='active').count()
        if credential_count >= 5:
            score += 100
            factors['credential_count'] = 0.1
        elif credential_count >= 3:
            score += 50
            factors['credential_count'] = 0.05
        else:
            factors['credential_count'] = 0.0
        
        # 5. Stabilité (10%)
        # Basé sur la régularité des activités
        factors['stability'] = 0.1
        score += 100  # Valeur par défaut
        
        # Créer ou mettre à jour le score
        credit_score, created = CreditScore.objects.update_or_create(
            holder_did=holder_did,
            defaults={
                'score': score,
                'factors': factors
            }
        )
        
        return credit_score


class LoanService:
    """Service pour la gestion des prêts"""
    
    @staticmethod
    def create_loan_request(
        holder_did,
        amount: float,
        purpose: str,
        duration_months: int,
        interest_rate: float
    ) -> LoanRequest:
        """Crée une demande de prêt"""
        # Calculer le score de crédit
        credit_score = CreditScoringService.calculate_credit_score(holder_did)
        
        loan = LoanRequest.objects.create(
            holder_did=holder_did,
            amount=amount,
            purpose=purpose,
            duration_months=duration_months,
            interest_rate=interest_rate,
            credit_score=credit_score.score
        )
        
        return loan
    
    @staticmethod
    def approve_loan(loan_id: str, reviewed_by) -> LoanRequest:
        """Approuve un prêt"""
        try:
            loan = LoanRequest.objects.get(id=loan_id)
        except LoanRequest.DoesNotExist:
            raise ValueError("Loan request not found")
        
        loan.status = 'approved'
        loan.reviewed_at = timezone.now()
        loan.reviewed_by = reviewed_by
        loan.approved_at = timezone.now()
        loan.due_date = timezone.now() + timedelta(days=loan.duration_months * 30)
        loan.save()
        
        return loan
    
    @staticmethod
    def disburse_loan(loan_id: str) -> Transaction:
        """Décaisse un prêt"""
        try:
            loan = LoanRequest.objects.get(id=loan_id, status='approved')
        except LoanRequest.DoesNotExist:
            raise ValueError("Loan not found or not approved")
        
        loan.status = 'disbursed'
        loan.disbursed_at = timezone.now()
        loan.save()
        
        transaction = Transaction.objects.create(
            loan=loan,
            transaction_type='disbursement',
            amount=loan.amount
        )
        
        return transaction
    
    @staticmethod
    def record_repayment(loan_id: str, amount: float, presentation=None) -> Transaction:
        """Enregistre un remboursement"""
        try:
            loan = LoanRequest.objects.get(id=loan_id)
        except LoanRequest.DoesNotExist:
            raise ValueError("Loan not found")
        
        transaction = Transaction.objects.create(
            loan=loan,
            transaction_type='repayment',
            amount=amount,
            presentation=presentation
        )
        
        # Vérifier si le prêt est entièrement remboursé
        total_repaid = loan.transactions.filter(
            transaction_type='repayment'
        ).aggregate(total=models.Sum('amount'))['total'] or 0
        
        if total_repaid >= loan.amount:
            loan.status = 'repaid'
            loan.save()
        
        return transaction
