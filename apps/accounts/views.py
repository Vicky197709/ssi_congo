"""
Views for accounts app - Application authentication (OTP-based)
"""
from django.shortcuts import render, redirect
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.views.decorators.http import require_http_methods
from django.contrib.auth import get_user_model
from django.contrib.auth.tokens import default_token_generator
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.template.loader import render_to_string
from django.core.mail import send_mail
from django.conf import settings as django_settings
from .models import CustomUser
from .forms import RegistrationForm, OTPForm, PhoneLoginForm
from .otp import OTPManager
from .services import EmailService, SMSService
from apps.ssi.models import AuditLog, DID, VerifiableCredential, SelectivePresentation, Schema


def get_client_ip(request):
    """
    Récupère l'adresse IP du client depuis la requête
    """
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip


def register(request):
    """
    Inscription d'un nouvel utilisateur
    Le compte doit être activé par l'admin
    Les comptes admin ne peuvent pas être créés via l'inscription publique
    """
    if request.method == 'POST':
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save(commit=False)
            
            # Empêcher la création de comptes admin via inscription publique
            if user.user_type == 'admin':
                messages.error(request, 'Les comptes administrateur ne peuvent pas être créés via l\'inscription publique.')
                return render(request, 'accounts/register.html', {'form': form})
            
            # En mode développement, activer automatiquement les comptes
            if django_settings.DEBUG:
                user.is_active = True
                messages.info(request, 'Compte activé automatiquement (mode développement)')
            else:
                user.is_active = False  # Nécessite activation admin en production
            
            user.save()
            
            AuditLog.log(
                user=user,
                action='USER_REGISTRATION',
                details=f"Inscription de l'utilisateur {user.username}",
                request=request
            )
            
            messages.success(
                request,
                'Compte créé avec succès. Vous pouvez maintenant vous connecter.'
            )
            return redirect('accounts:login')
    else:
        form = RegistrationForm()
    
    return render(request, 'accounts/register.html', {'form': form})


def login_view(request):
    """
    Connexion par numéro de téléphone
    Envoie un OTP par SMS (simulé)
    """
    if request.method == 'POST':
        form = PhoneLoginForm(request.POST)
        if form.is_valid():
            phone_number = form.cleaned_data['phone_number']
            try:
                user = CustomUser.objects.get(phone_number=phone_number)
                
                if not user.is_active:
                    messages.error(request, 'Votre compte n\'est pas encore activé par l\'administrateur')
                    return render(request, 'accounts/login.html', {'form': form})
                
                # Générer et envoyer OTP avec rate limiting
                try:
                    otp = OTPManager.generate_otp(user)
                    
                    # Envoyer OTP par SMS (priorité)
                    sms_sent = SMSService.send_otp_sms(user.phone_number, otp)
                    if sms_sent:
                        messages.success(request, 'Code OTP envoyé par SMS')
                    # Fallback: envoyer par email
                    elif user.email:
                        EmailService.send_otp_email(user.email, otp, user.username)
                        messages.success(request, 'Code OTP envoyé par email')
                    else:
                        # Fallback: afficher l'OTP en démo
                        messages.info(request, f'OTP de démonstration: {otp}')
                except Exception as e:
                    messages.error(request, str(e))
                    return render(request, 'accounts/login.html', {'form': form})
                
                # Stocker l'utilisateur en session pour la vérification
                request.session['pending_user_id'] = user.id
                
                return redirect('accounts:otp')
                
            except CustomUser.DoesNotExist:
                messages.error(request, 'Numéro de téléphone non trouvé')
    else:
        form = PhoneLoginForm()
    
    return render(request, 'accounts/login.html', {'form': form})


def verify_otp(request):
    """
    Vérification de l'OTP
    """
    user_id = request.session.get('pending_user_id')
    if not user_id:
        return redirect('accounts:login')
    
    try:
        user = CustomUser.objects.get(id=user_id)
    except CustomUser.DoesNotExist:
        return redirect('accounts:login')
    
    if request.method == 'POST':
        # Récupérer le code OTP depuis le champ unique
        otp_code = request.POST.get('otp_code', '')
        
        if len(otp_code) == 6 and OTPManager.verify_otp(user, otp_code):
            login(request, user)
            
            # Nettoyer la session
            request.session.pop('pending_user_id', None)
            
            AuditLog.log(
                user=user,
                action='LOGIN_APPLICATIVE',
                details='Connexion OTP réussie',
                request=request
            )
            
            # Réinitialiser les échecs de connexion
            from apps.admin_dashboard.security_service import SecurityService
            SecurityService.clear_failed_login_attempts(user, get_client_ip(request))
            
            messages.success(request, 'Connexion réussie')
            
            # Redirection selon le type d'utilisateur
            if user.user_type == 'admin':
                return redirect('admin_dashboard:dashboard')
            elif user.user_type == 'holder':
                return redirect('ssi:holder_dashboard')
            elif user.user_type == 'issuer':
                return redirect('ssi:issuer_dashboard')
            elif user.user_type == 'verifier':
                return redirect('ssi:verifier_dashboard')
            else:
                return redirect('home')
        else:
            # Détecter les échecs de connexion
            from apps.admin_dashboard.security_service import SecurityService
            SecurityService.detect_failed_login_attempts(user, get_client_ip(request))
            
            if OTPManager.has_too_many_attempts(user):
                OTPManager.reset_otp(user)
                messages.error(request, 'Trop de tentatives. Veuillez redemander un OTP.')
                return redirect('accounts:login')
            
            messages.error(request, 'Code OTP incorrect')
    
    # Pour les requêtes GET ou après erreur POST
    return render(request, 'accounts/otp.html', {'user': user})


@login_required
def logout_view(request):
    """
    Déconnexion
    """
    AuditLog.log(
        user=request.user,
        action='LOGOUT',
        details='Déconnexion',
        request=request
    )
    
    request.session.flush()
    messages.success(request, 'Déconnexion réussie')
    return redirect('accounts:login')


@login_required
def profile(request):
    """
    Profil utilisateur avec statistiques dynamiques et activités récentes
    """
    from apps.ssi.models import DID, VerifiableCredential, SelectivePresentation, AuditLog
    
    # Récupérer les données selon le rôle de l'utilisateur
    credentials_count = 0
    presentations_count = 0
    services_count = 0
    reputation_score = 0
    recent_activities = []
    
    if request.user.user_type == 'holder':
        try:
            did = request.user.did
            credentials_count = VerifiableCredential.objects.filter(holder=did, status='active').count()
            presentations_count = SelectivePresentation.objects.filter(holder=did).count()
            # Services financiers accessibles (KYC complet)
            services_count = VerifiableCredential.objects.filter(
                holder=did, 
                status='active',
                schema__name__icontains='kyc'
            ).count()
            reputation_score = min(100, (credentials_count * 10) + (presentations_count * 5))
            
            # Activités récentes (limitées à 4 pour affichage 2x2)
            recent_activities = AuditLog.objects.filter(
                user=request.user
            ).order_by('-timestamp')[:4]
        except DID.DoesNotExist:
            pass
    elif request.user.user_type == 'issuer':
        try:
            did = request.user.did
            issued_credentials_count = VerifiableCredential.objects.filter(issuer=did, status='active').count()
            schemas_count = Schema.objects.filter(issuer=did, is_active=True).count()
            holders_count = CustomUser.objects.filter(user_type='holder').count()
            verification_rate = 85  # Placeholder - calculer le vrai taux
            
            # Activités récentes (limitées à 4 pour affichage 2x2)
            recent_activities = AuditLog.objects.filter(
                user=request.user
            ).order_by('-timestamp')[:4]
            
            # Override pour issuer
            credentials_count = issued_credentials_count
            presentations_count = schemas_count
            services_count = holders_count
            reputation_score = min(100, (issued_credentials_count * 5) + (schemas_count * 10))
        except (DID.DoesNotExist, Schema.DoesNotExist):
            pass
    elif request.user.user_type == 'verifier':
        try:
            did = request.user.did
            verifications_count = SelectivePresentation.objects.filter(verifier=did).count()
            verified_count = SelectivePresentation.objects.filter(verifier=did, verified=True).count()
            rejected_count = SelectivePresentation.objects.filter(verifier=did, verified=False).count()
            pending_count = SelectivePresentation.objects.filter(verifier=did, verified__isnull=True).count()
            reputation_score = min(100, verifications_count * 10)
            
            # Activités récentes (limitées à 4 pour affichage 2x2)
            recent_activities = AuditLog.objects.filter(
                user=request.user
            ).order_by('-timestamp')[:4]
            
            # Override pour verifier
            credentials_count = verifications_count
            presentations_count = verified_count
            services_count = rejected_count
        except DID.DoesNotExist:
            pass
    elif request.user.user_type == 'admin':
        total_users = CustomUser.objects.count()
        total_credentials = VerifiableCredential.objects.count()
        total_schemas = Schema.objects.count()
        active_sessions = CustomUser.objects.filter(is_active=True).count()
        
        # Activités récentes (limitées à 4 pour affichage 2x2)
        recent_activities = AuditLog.objects.filter(
            user=request.user
        ).order_by('-timestamp')[:4]
        
        # Override pour admin
        credentials_count = total_credentials
        presentations_count = total_schemas
        services_count = total_users
        reputation_score = active_sessions
    
    context = {
        'user': request.user,
        'credentials_count': credentials_count,
        'presentations_count': presentations_count,
        'services_count': services_count,
        'reputation_score': reputation_score,
        'recent_activities': recent_activities,
    }
    
    return render(request, 'accounts/profile.html', context)


def password_reset_request(request):
    """
    Demande de réinitialisation de mot de passe
    """
    if request.method == 'POST':
        email = request.POST.get('email')
        try:
            user = CustomUser.objects.get(email=email)
            
            # Generate token
            token = default_token_generator.make_token(user)
            uid = urlsafe_base64_encode(force_bytes(user.pk))
            
            # Send email with reset link
            reset_url = f"{django_settings.BASE_URL}/accounts/password-reset/{uid}/{token}/"
            
            EmailService.send_password_reset_email(
                user.email,
                reset_url,
                user.username
            )
            
            messages.success(request, 'Un email de réinitialisation a été envoyé.')
            return redirect('accounts:password_reset_done')
            
        except CustomUser.DoesNotExist:
            messages.error(request, 'Aucun utilisateur trouvé avec cet email.')
    
    return render(request, 'accounts/password_reset_request.html')


def password_reset_confirm(request, uidb64, token):
    """
    Confirmation de réinitialisation de mot de passe
    """
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        user = CustomUser.objects.get(pk=uid)
        
        if default_token_generator.check_token(user, token):
            if request.method == 'POST':
                new_password = request.POST.get('new_password')
                confirm_password = request.POST.get('confirm_password')
                
                if new_password == confirm_password:
                    user.set_password(new_password)
                    user.save()
                    
                    messages.success(request, 'Votre mot de passe a été réinitialisé avec succès.')
                    return redirect('accounts:login')
                else:
                    messages.error(request, 'Les mots de passe ne correspondent pas.')
            
            return render(request, 'accounts/password_reset_confirm.html')
        else:
            messages.error(request, 'Le lien de réinitialisation est invalide ou a expiré.')
            return redirect('accounts:password_reset_request')
            
    except (TypeError, ValueError, OverflowError, CustomUser.DoesNotExist):
        messages.error(request, 'Le lien de réinitialisation est invalide.')
        return redirect('accounts:password_reset_request')


def password_reset_done(request):
    """
    Page de confirmation d'envoi d'email de réinitialisation
    """
    return render(request, 'accounts/password_reset_done.html')


@login_required
def enable_2fa(request):
    """
    Activer la 2FA pour l'utilisateur
    """
    if request.method == 'POST':
        # Générer un secret 2FA (en production, utiliser pyotp ou django-otp)
        import pyotp
        secret = pyotp.random_base32()
        
        request.user.two_factor_secret = secret
        request.user.two_factor_enabled = True
        request.user.save()
        
        # Générer le QR code (en production, utiliser qrcode library)
        messages.success(request, '2FA activée avec succès. Votre secret est: ' + secret)
        return redirect('accounts:profile')
    
    return render(request, 'accounts/enable_2fa.html')


@login_required
def disable_2fa(request):
    """
    Désactiver la 2FA pour l'utilisateur
    """
    if request.method == 'POST':
        request.user.two_factor_enabled = False
        request.user.two_factor_secret = None
        request.user.save()
        
        messages.success(request, '2FA désactivée avec succès')
        return redirect('accounts:profile')
    
    return render(request, 'accounts/disable_2fa.html')


@login_required
def delete_account(request):
    """
    Suppression du compte utilisateur
    """
    if request.method == 'POST':
        password = request.POST.get('password')
        if request.user.check_password(password):
            user = request.user
            user.delete()
            messages.success(request, 'Votre compte a été supprimé avec succès')
            return redirect('login')
        else:
            messages.error(request, 'Mot de passe incorrect')
    
    return render(request, 'accounts/delete_account.html')


@login_required
def activity_history(request):
    """
    Historique complet des activités de l'utilisateur
    """
    from apps.ssi.models import VerifiableCredential, SelectivePresentation
    from apps.financial.models import KYCRecord, LoanRequest
    
    activities = []
    
    # Récupérer les credentials
    credentials = VerifiableCredential.objects.filter(holder=request.user.did).order_by('-issued_at')[:20]
    for cred in credentials:
        activities.append({
            'action': 'create',
            'details': f'Credential reçu: {cred.schema.name}',
            'timestamp': cred.issued_at,
            'type': 'credential'
        })
    
    # Récupérer les présentations
    presentations = SelectivePresentation.objects.filter(holder=request.user.did).order_by('-created_at')[:20]
    for pres in presentations:
        activities.append({
            'action': 'share',
            'details': f'Présentation partagée avec {pres.verifier.did|slice:":15"}...',
            'timestamp': pres.created_at,
            'type': 'presentation'
        })
    
    # Récupérer les KYC
    kyc_records = KYCRecord.objects.filter(holder_did=request.user.did).order_by('-created_at')[:20]
    for kyc in kyc_records:
        activities.append({
            'action': 'create',
            'details': f'Enregistrement KYC créé',
            'timestamp': kyc.created_at,
            'type': 'kyc'
        })
    
    # Récupérer les demandes de crédit
    loan_requests = LoanRequest.objects.filter(holder_did=request.user.did).order_by('-created_at')[:20]
    for loan in loan_requests:
        activities.append({
            'action': 'create',
            'details': f'Demande de crédit: {loan.purpose|truncatewords:5}',
            'timestamp': loan.created_at,
            'type': 'loan'
        })
    
    # Trier par date
    activities.sort(key=lambda x: x['timestamp'], reverse=True)
    
    return render(request, 'accounts/activity_history.html', {
        'activities': activities[:50]  # Limiter à 50 activités
    })


@login_required
def settings(request):
    """
    Page des paramètres utilisateur
    """
    return render(request, 'accounts/settings.html')


@login_required
def update_profile(request):
    """
    Mettre à jour les informations du profil
    """
    if request.method == 'POST':
        username = request.POST.get('username')
        email = request.POST.get('email')
        phone_number = request.POST.get('phone_number')
        bio = request.POST.get('bio')
        
        # Vérifier si le nom d'utilisateur est déjà pris
        if CustomUser.objects.filter(username=username).exclude(pk=request.user.pk).exists():
            messages.error(request, 'Ce nom d\'utilisateur est déjà pris')
            return redirect('accounts:settings')
        
        # Vérifier si l'email est déjà pris
        if CustomUser.objects.filter(email=email).exclude(pk=request.user.pk).exists():
            messages.error(request, 'Cet email est déjà utilisé')
            return redirect('accounts:settings')
        
        request.user.username = username
        request.user.email = email
        request.user.phone_number = phone_number
        request.user.bio = bio
        request.user.save()
        
        messages.success(request, 'Profil mis à jour avec succès')
        return redirect('accounts:settings')
    
    return redirect('accounts:settings')


@login_required
def change_password(request):
    """
    Changer le mot de passe de l'utilisateur
    """
    if request.method == 'POST':
        old_password = request.POST.get('old_password')
        new_password = request.POST.get('new_password')
        confirm_password = request.POST.get('confirm_password')
        
        if not request.user.check_password(old_password):
            messages.error(request, 'L\'ancien mot de passe est incorrect')
            return redirect('accounts:settings')
        
        if new_password != confirm_password:
            messages.error(request, 'Les nouveaux mots de passe ne correspondent pas')
            return redirect('accounts:settings')
        
        if len(new_password) < 8:
            messages.error(request, 'Le mot de passe doit contenir au moins 8 caractères')
            return redirect('accounts:settings')
        
        request.user.set_password(new_password)
        request.user.save()
        
        messages.success(request, 'Mot de passe changé avec succès')
        return redirect('accounts:settings')
    
    return redirect('accounts:settings')


@login_required
def update_notifications(request):
    """
    Mettre à jour les préférences de notification
    """
    if request.method == 'POST':
        request.user.email_notifications = request.POST.get('email_notifications') == 'on'
        request.user.sms_notifications = request.POST.get('sms_notifications') == 'on'
        request.user.credential_notifications = request.POST.get('credential_notifications') == 'on'
        request.user.presentation_notifications = request.POST.get('presentation_notifications') == 'on'
        request.user.save()
        
        messages.success(request, 'Préférences de notification mises à jour')
        return redirect('accounts:settings')
    
    return redirect('accounts:settings')


@login_required
def update_privacy(request):
    """
    Mettre à jour les paramètres de confidentialité
    """
    if request.method == 'POST':
        request.user.profile_visible = request.POST.get('profile_visible') == 'on'
        request.user.show_did = request.POST.get('show_did') == 'on'
        request.user.default_disclosure = request.POST.get('default_disclosure', 'standard')
        request.user.save()
        
        messages.success(request, 'Paramètres de confidentialité mis à jour')
        return redirect('accounts:settings')
    
    return redirect('accounts:settings')


@login_required
def update_preferences(request):
    """
    Mettre à jour les préférences système
    """
    if request.method == 'POST':
        request.user.language = request.POST.get('language', 'fr')
        request.user.timezone = request.POST.get('timezone', 'Africa/Kinshasa')
        request.user.theme = request.POST.get('theme', 'light')
        request.user.save()
        
        messages.success(request, 'Préférences système mises à jour')
        return redirect('accounts:settings')
    
    return redirect('accounts:settings')


@login_required
def register_device_token(request):
    """
    Enregistrer le device token pour les notifications push
    """
    if request.method == 'POST':
        device_token = request.POST.get('device_token')
        platform = request.POST.get('platform', 'unknown')  # ios, android, web
        
        if device_token:
            request.user.device_token = device_token
            request.user.push_notifications = request.POST.get('push_enabled', 'true') == 'true'
            request.user.save()
            
            from django.http import JsonResponse
            return JsonResponse({
                'success': True,
                'message': 'Device token enregistré avec succès'
            })
        else:
            from django.http import JsonResponse
            return JsonResponse({
                'success': False,
                'message': 'Device token manquant'
            }, status=400)
    
    from django.http import JsonResponse
    return JsonResponse({
        'success': False,
        'message': 'Méthode non autorisée'
    }, status=405)


@login_required
def delete_account(request):
    """
    Supprimer le compte utilisateur
    """
    if request.method == 'POST':
        # Confirmer la suppression avec le mot de passe
        password = request.POST.get('password')
        if not request.user.check_password(password):
            messages.error(request, 'Mot de passe incorrect')
            return redirect('accounts:settings')
        
        # Supprimer le compte
        user = request.user
        user.delete()
        
        messages.success(request, 'Votre compte a été supprimé avec succès')
        return redirect('home')
    
    return render(request, 'accounts/delete_account.html')
