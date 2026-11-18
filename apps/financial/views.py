"""
Views for financial app
"""
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.utils import timezone
from django.db import models
from .models import KYCRecord, LoanRequest, CreditScore, Transaction
from .services import KYCService, CreditScoringService, LoanService


@login_required
def financial_dashboard(request):
    """
    Dashboard financier
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    # Récupérer les données
    kyc_records = KYCRecord.objects.filter(holder_did=did).order_by('-created_at')
    loan_requests = LoanRequest.objects.filter(holder_did=did).order_by('-created_at')
    
    try:
        credit_score = did.credit_score
    except CreditScore.DoesNotExist:
        credit_score = None
    
    approved_loans = loan_requests.filter(status='approved').count()
    
    return render(request, 'financial/dashboard.html', {
        'kyc_records': kyc_records,
        'loan_requests': loan_requests,
        'credit_score': credit_score,
        'approved_loans': approved_loans
    })


@login_required
def create_kyc(request):
    """
    Créer un enregistrement KYC en utilisant les credentials SSI
    """
    from apps.ssi.models import VerifiableCredential
    
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    # Récupérer les credentials disponibles du holder
    available_credentials = VerifiableCredential.objects.filter(
        holder=did, 
        status='active'
    )
    
    if request.method == 'POST':
        full_name = request.POST.get('full_name')
        date_of_birth = request.POST.get('date_of_birth')
        national_id = request.POST.get('national_id')
        address = request.POST.get('address')
        phone = request.POST.get('phone')
        email = request.POST.get('email')
        
        # Récupérer les credentials sélectionnés
        credential_ids = request.POST.getlist('credentials')
        credentials_used = VerifiableCredential.objects.filter(
            id__in=credential_ids,
            holder=did
        )
        
        try:
            kyc = KYCService.create_kyc_record(
                holder_did=did,
                credentials_used=credentials_used,
                full_name=full_name,
                date_of_birth=date_of_birth,
                national_id=national_id,
                address=address,
                phone=phone,
                email=email
            )
            messages.success(request, f'Enregistrement KYC créé avec {credentials_used.count()} credentials: {kyc.id}')
            return redirect('financial:dashboard')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'financial/create_kyc.html', {
        'available_credentials': available_credentials
    })


@login_required
def create_loan_request(request):
    """
    Créer une demande de prêt
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    if request.method == 'POST':
        amount = float(request.POST.get('amount'))
        purpose = request.POST.get('purpose')
        duration_months = int(request.POST.get('duration_months'))
        interest_rate = float(request.POST.get('interest_rate', 10.0))
        
        try:
            loan = LoanService.create_loan_request(
                holder_did=did,
                amount=amount,
                purpose=purpose,
                duration_months=duration_months,
                interest_rate=interest_rate
            )
            messages.success(request, f'Demande de prêt créée avec score de crédit {loan.credit_score}: {loan.id}')
            return redirect('financial:dashboard')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'financial/create_loan.html')


@login_required
def loan_detail(request, loan_id):
    """
    Détails d'une demande de prêt
    """
    try:
        loan = LoanRequest.objects.get(id=loan_id, holder_did=request.user.did)
    except LoanRequest.DoesNotExist:
        messages.error(request, 'Prêt introuvable')
        return redirect('financial:dashboard')
    
    return render(request, 'financial/loan_detail.html', {
        'loan': loan
    })


@login_required
def kyc_detail(request, kyc_id):
    """
    Détails d'un enregistrement KYC
    """
    try:
        kyc = KYCRecord.objects.get(id=kyc_id, holder_did=request.user.did)
    except KYCRecord.DoesNotExist:
        messages.error(request, 'Enregistrement KYC introuvable')
        return redirect('financial:dashboard')
    
    return render(request, 'financial/kyc_detail.html', {
        'kyc': kyc
    })


@login_required
def kyc_status(request):
    """
    Consultation du statut KYC
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    kyc_records = KYCRecord.objects.filter(holder_did=did).order_by('-created_at')
    
    return render(request, 'financial/kyc_status.html', {
        'kyc_records': kyc_records
    })


@login_required
def kyc_history(request):
    """
    Historique des vérifications KYC
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    kyc_records = KYCRecord.objects.filter(holder_did=did).order_by('-created_at')
    
    return render(request, 'financial/kyc_history.html', {
        'kyc_records': kyc_records
    })


@login_required
def verify_kyc(request, kyc_id):
    """
    Vérification KYC automatisée
    """
    try:
        kyc = KYCRecord.objects.get(id=kyc_id)
        
        if request.method == 'POST':
            action = request.POST.get('action')
            
            if action == 'approve':
                KYCService.verify_kyc(kyc.id, verified_by=request.user, status='verified')
                messages.success(request, 'KYC validé avec succès')
            elif action == 'reject':
                KYCService.verify_kyc(
                    kyc.id,
                    verified_by=request.user,
                    status='rejected',
                    reason=request.POST.get('rejection_reason'),
                )
                messages.success(request, 'KYC rejeté')
            
            return redirect('financial:kyc_detail', kyc_id=kyc.id)
        
        return render(request, 'financial/verify_kyc.html', {'kyc': kyc})
        
    except KYCRecord.DoesNotExist:
        messages.error(request, 'Enregistrement KYC introuvable')
        return redirect('financial:dashboard')


@login_required
def kyc_admin(request):
    """
    Supervision des vérifications KYC (Admin)
    """
    if request.user.user_type != 'admin':
        messages.error(request, 'Accès non autorisé')
        return redirect('financial:dashboard')
    
    kyc_records = KYCRecord.objects.all().order_by('-created_at')
    
    return render(request, 'financial/kyc_admin.html', {
        'kyc_records': kyc_records
    })


@login_required
def my_loan_requests(request):
    """
    Liste des demandes de crédit
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    loan_requests = LoanRequest.objects.filter(holder_did=did).order_by('-created_at')
    
    return render(request, 'financial/my_loan_requests.html', {
        'loan_requests': loan_requests
    })


@login_required
def process_loan(request, loan_id):
    """
    Traitement d'une demande de crédit (approbation/rejet)
    """
    try:
        loan = LoanRequest.objects.get(id=loan_id)
        
        if request.method == 'POST':
            action = request.POST.get('action')
            
            if action == 'approve':
                loan.status = 'approved'
                loan.approved_at = timezone.now()
                loan.save()
                messages.success(request, 'Demande de crédit approuvée')
            elif action == 'reject':
                loan.status = 'rejected'
                loan.rejected_at = timezone.now()
                loan.save()
                messages.success(request, 'Demande de crédit rejetée')
            
            return redirect('financial:loan_detail', loan_id=loan.id)
        
        return render(request, 'financial/process_loan.html', {'loan': loan})
        
    except LoanRequest.DoesNotExist:
        messages.error(request, 'Demande de crédit introuvable')
        return redirect('financial:dashboard')


@login_required
def loan_history(request):
    """
    Historique des crédits octroyés
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    loan_requests = LoanRequest.objects.filter(
        holder_did=did,
        status='approved'
    ).order_by('-created_at')
    
    return render(request, 'financial/loan_history.html', {
        'loan_requests': loan_requests
    })


@login_required
def loan_admin(request):
    """
    Gestion des demandes de crédit (Admin)
    """
    if request.user.user_type != 'admin':
        messages.error(request, 'Accès non autorisé')
        return redirect('financial:dashboard')
    
    loan_requests = LoanRequest.objects.all().order_by('-created_at')
    
    return render(request, 'financial/loan_admin.html', {
        'loan_requests': loan_requests
    })


@login_required
def repay_loan(request, loan_id):
    """
    Enregistrement d'un remboursement
    """
    try:
        loan = LoanRequest.objects.get(id=loan_id, holder_did=request.user.did)
        
        if request.method == 'POST':
            amount = float(request.POST.get('amount'))
            
            try:
                # Créer une transaction de remboursement
                Transaction.objects.create(
                    loan=loan,
                    transaction_type='repayment',
                    amount=amount
                )
                messages.success(request, f'Remboursement de {amount} USD enregistré')
                return redirect('financial:loan_detail', loan_id=loan.id)
            except Exception as e:
                messages.error(request, f'Erreur: {str(e)}')
        
        # Calculer le montant remboursé à partir des transactions
        amount_repaid = Transaction.objects.filter(
            loan=loan,
            transaction_type='repayment'
        ).aggregate(total=models.Sum('amount'))['total'] or 0
        amount_remaining = max(loan.amount - amount_repaid, 0)
        repayment_progress = min(100, round(float(amount_repaid) / float(loan.amount) * 100)) if loan.amount else 0

        # Mensualité estimée, calculée comme dans la simulation de crédit
        months = loan.duration_months or 1
        monthly_rate = float(loan.interest_rate) / 12 / 100
        amount_value = float(loan.amount)
        if monthly_rate > 0:
            monthly_payment = amount_value * (monthly_rate * (1 + monthly_rate) ** months) / ((1 + monthly_rate) ** months - 1)
        else:
            monthly_payment = amount_value / months

        return render(request, 'financial/repay_loan.html', {
            'loan': loan,
            'amount_repaid': amount_repaid,
            'amount_remaining': amount_remaining,
            'repayment_progress': repayment_progress,
            'monthly_payment': monthly_payment,
        })
        
    except LoanRequest.DoesNotExist:
        messages.error(request, 'Demande de crédit introuvable')
        return redirect('financial:dashboard')


@login_required
def track_repayments(request, loan_id):
    """
    Suivi des remboursements effectués
    """
    try:
        loan = LoanRequest.objects.get(id=loan_id, holder_did=request.user.did)
        transactions = Transaction.objects.filter(loan=loan).order_by('-created_at')

        amount_repaid = Transaction.objects.filter(
            loan=loan,
            transaction_type='repayment'
        ).aggregate(total=models.Sum('amount'))['total'] or 0
        amount_remaining = max(loan.amount - amount_repaid, 0)
        repayment_progress = min(100, round(float(amount_repaid) / float(loan.amount) * 100)) if loan.amount else 0

        return render(request, 'financial/track_repayments.html', {
            'loan': loan,
            'transactions': transactions,
            'amount_repaid': amount_repaid,
            'amount_remaining': amount_remaining,
            'repayment_progress': repayment_progress,
        })
        
    except LoanRequest.DoesNotExist:
        messages.error(request, 'Demande de crédit introuvable')
        return redirect('financial:dashboard')


@login_required
def simulate_loan(request):
    """
    Simulation de mensualités et éligibilité
    """
    if request.method == 'POST':
        amount = float(request.POST.get('amount'))
        duration_months = int(request.POST.get('duration_months'))
        interest_rate = float(request.POST.get('interest_rate', 10.0))
        
        # Calcul des mensualités
        monthly_rate = interest_rate / 12 / 100
        if monthly_rate > 0:
            monthly_payment = amount * (monthly_rate * (1 + monthly_rate) ** duration_months) / ((1 + monthly_rate) ** duration_months - 1)
        else:
            monthly_payment = amount / duration_months
        
        total_payment = monthly_payment * duration_months
        total_interest = total_payment - amount
        
        return render(request, 'financial/simulate_loan.html', {
            'amount': amount,
            'duration_months': duration_months,
            'interest_rate': interest_rate,
            'monthly_payment': monthly_payment,
            'total_payment': total_payment,
            'total_interest': total_interest
        })
    
    return render(request, 'financial/simulate_loan.html')


@login_required
def credit_score(request):
    """
    Consultation du score de crédit
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        credit_score = CreditScore.objects.get(holder_did=did)
    except CreditScore.DoesNotExist:
        credit_score = None
    
    return render(request, 'financial/credit_score.html', {
        'credit_score': credit_score
    })


@login_required
def credit_score_details(request):
    """
    Détail des composantes du score
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        credit_score = CreditScore.objects.get(holder_did=did)
        # Les facteurs sont stockés sur le score lui-même (JSONField `factors`)
        score_factors = credit_score.factors or None
    except CreditScore.DoesNotExist:
        credit_score = None
        score_factors = None
    
    return render(request, 'financial/credit_score_details.html', {
        'credit_score': credit_score,
        'score_factors': score_factors
    })


@login_required
def credit_score_history(request):
    """
    Évolution du score dans le temps
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        credit_scores = CreditScore.objects.filter(holder_did=did).order_by('-calculated_at')
    except CreditScore.DoesNotExist:
        credit_scores = []
    
    return render(request, 'financial/credit_score_history.html', {
        'credit_scores': credit_scores
    })


@login_required
def improve_credit_score(request):
    """
    Recommandations pour améliorer le score
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        credit_score = CreditScore.objects.get(holder_did=did)
    except CreditScore.DoesNotExist:
        credit_score = None

    # Recommandations déduites des données réelles du holder (KYC, remboursements, score)
    recommendations = []
    if credit_score is None:
        recommendations.append("Créez un enregistrement KYC pour établir votre premier score de crédit.")
    else:
        if not KYCRecord.objects.filter(holder_did=did, status='verified').exists():
            recommendations.append("Faites valider votre KYC : une identité vérifiée rassure les prêteurs.")
        if not Transaction.objects.filter(loan__holder_did=did, transaction_type='repayment').exists():
            recommendations.append("Effectuez un premier remboursement pour démontrer votre sérieux.")
        if LoanRequest.objects.filter(holder_did=did, status='defaulted').exists():
            recommendations.append("Régularisez les crédits en défaut avant toute nouvelle demande.")
        if credit_score.score < 700:
            recommendations.append("Remboursez vos échéances avant leur date limite : la régularité des paiements pèse le plus lourd dans le score.")
        else:
            recommendations.append("Votre score est solide : maintenez votre rythme de remboursement actuel.")
    
    return render(request, 'financial/improve_credit_score.html', {
        'credit_score': credit_score,
        'recommendations': recommendations
    })


@login_required
def issue_financial_credential(request):
    """
    Émission de credentials financiers (revenus, emploi)
    """
    if request.user.user_type != 'issuer':
        messages.error(request, 'Accès non autorisé')
        return redirect('financial:dashboard')
    
    if request.method == 'POST':
        holder_did = request.POST.get('holder_did')
        credential_type = request.POST.get('credential_type')
        credential_data = request.POST.get('credential_data')
        
        try:
            import json
            data = json.loads(credential_data)
            # Logique d'émission du credential financier
            messages.success(request, 'Credential financier émis avec succès')
            return redirect('financial:dashboard')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'financial/issue_financial_credential.html')


@login_required
def financial_credentials(request):
    """
    Liste des credentials financiers
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    from apps.ssi.models import VerifiableCredential
    
    did = request.user.did
    financial_credentials = VerifiableCredential.objects.filter(
        holder=did,
        schema__name__icontains='finance'
    ).order_by('-issued_at')
    
    return render(request, 'financial/financial_credentials.html', {
        'financial_credentials': financial_credentials
    })


@login_required
def present_financial_credential(request):
    """
    Présentation de credentials financiers pour KYC ou crédit
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    from apps.ssi.models import VerifiableCredential
    
    did = request.user.did
    financial_credentials = VerifiableCredential.objects.filter(
        holder=did,
        schema__name__icontains='finance',
        status='active'
    ).order_by('-issued_at')
    
    return render(request, 'financial/present_financial_credential.html', {
        'financial_credentials': financial_credentials
    })
