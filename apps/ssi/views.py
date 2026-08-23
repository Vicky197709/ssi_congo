"""
Views for SSI app - All 18 use cases
Holder (6): Create DID, Manage Wallet, Receive Credential, View Credentials, Present Credential, View History
Issuer (5): Create Schema, Modify Schema, Issue Credential, Revoke Credential, View Issued Credentials
Verifier (3): Request Presentation, Verify Credential, View Verification Results
"""
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.views.decorators.http import require_http_methods
from django.http import JsonResponse
from django.db.models import Q
from .models import DID, Schema, VerifiableCredential, SelectivePresentation, PresentationRequest, AuditLog, Notification
from .services import DIDManager, SchemaManager, CredentialManager, PresentationManager
from .services_extra.notifications import NotificationService
from .services_extra.analytics import AnalyticsService
from .crypto import SSICrypto
from apps.accounts.permissions import require_holder, require_issuer, require_verifier, require_admin


# ============ HOLDER VIEWS (6 cas) ============

@login_required
@require_holder
def holder_dashboard(request):
    """
    Dashboard du Holder
    """
    try:
        did = request.user.did
    except DID.DoesNotExist:
        did = None
    
    credentials = VerifiableCredential.objects.filter(holder=did).order_by('-issued_at') if did else []
    
    # Calculer les statistiques
    active_count = sum(1 for c in credentials if c.status == 'active')
    expired_count = sum(1 for c in credentials if c.status == 'expired')
    revoked_count = sum(1 for c in credentials if c.status == 'revoked')
    
    # Calculer les présentations et réputation
    presentations_count = SelectivePresentation.objects.filter(holder=did).count() if did else 0
    reputation_score = min(100, (active_count * 10) + (presentations_count * 5))
    
    return render(request, 'ssi/holder_dashboard.html', {
        'did': did,
        'credentials': credentials,
        'user_type': 'holder',
        'active_count': active_count,
        'expired_count': expired_count,
        'revoked_count': revoked_count,
        'presentations_count': presentations_count,
        'reputation_score': reputation_score
    })


@login_required
def create_did(request):
    """
    Création d'un DID avec passphrase dédiée
    Accessible aux holders, issuers et verifiers
    """
    try:
        did = request.user.did
        messages.warning(request, 'Vous avez déjà un DID')
        if request.user.user_type == 'holder':
            return redirect('ssi:holder_dashboard')
        elif request.user.user_type == 'issuer':
            return redirect('ssi:issuer_dashboard')
        elif request.user.user_type == 'verifier':
            return redirect('ssi:verifier_dashboard')
        else:
            return redirect('home')
    except DID.DoesNotExist:
        pass  # L'utilisateur n'a pas encore de DID, continuer
    
    if request.method == 'POST':
        passphrase = request.POST.get('passphrase')
        passphrase_confirm = request.POST.get('passphrase_confirm')
        service_endpoint = request.POST.get('service_endpoint', '')
        
        # 1. Valider la passphrase
        if len(passphrase) < 12:
            messages.error(request, 'La passphrase doit faire au moins 12 caractères')
            return render(request, 'ssi/create_did.html')
        
        if passphrase != passphrase_confirm:
            messages.error(request, 'Les passphrases ne correspondent pas')
            return render(request, 'ssi/create_did.html')
        
        # 2. Créer le DID
        try:
            did = DIDManager.create_did(
                request.user,
                passphrase,
                service_endpoint
            )
            messages.success(request, f'DID créé avec succès: {did.did}')
            
            # Stocker la passphrase en session temporairement
            request.session['wallet_passphrase'] = passphrase
            request.session['wallet_unlocked'] = True
            
            # Rediriger vers le dashboard approprié
            if request.user.user_type == 'holder':
                return redirect('ssi:holder_dashboard')
            elif request.user.user_type == 'issuer':
                return redirect('ssi:issuer_dashboard')
            elif request.user.user_type == 'verifier':
                return redirect('ssi:verifier_dashboard')
            else:
                return redirect('home')
        except ValidationError as e:
            messages.error(request, f'Erreur de validation: {str(e)}')
        except Exception as e:
            import traceback
            messages.error(request, f'Erreur lors de la création du DID: {str(e)}')
            print(f"Erreur DID creation: {str(e)}")
            print(traceback.format_exc())
    
    return render(request, 'ssi/create_did.html')


@login_required
@require_holder
def unlock_wallet(request):
    """
    Déverrouille le wallet avec la passphrase
    """
    if request.method == 'POST':
        passphrase = request.POST.get('passphrase')
        
        try:
            did = request.user.did
            
            # Vérifier que la passphrase est correcte
            private_key = SSICrypto.decrypt_private_key(did.private_key_encrypted, passphrase)
            
            # Stocker la passphrase en session
            request.session['wallet_passphrase'] = passphrase
            request.session['wallet_unlocked'] = True
            
            AuditLog.log(
                user=request.user,
                action='LOGIN_SSI',
                details='Déverrouillage du wallet SSI',
                request=request
            )
            
            messages.success(request, 'Wallet déverrouillé avec succès')
            return redirect(request.GET.get('next', 'ssi:holder_dashboard'))
        except Exception:
            AuditLog.log(
                user=request.user,
                action='FAILED_PASSPHRASE',
                details='Tentative de déverrouillage wallet',
                request=request
            )
            messages.error(request, 'Passphrase incorrecte')
    
    return render(request, 'ssi/unlock_wallet.html')


@login_required
@require_holder
def wallet(request):
    """
    Gestion du portefeuille
    Cas d'utilisation 2: Holder - Gérer son portefeuille
    """
    if not request.session.get('wallet_unlocked'):
        return redirect('ssi:unlock_wallet')
    
    did = request.user.did
    credentials = VerifiableCredential.objects.filter(holder=did).order_by('-issued_at')
    
    return render(request, 'ssi/wallet.html', {
        'did': did,
        'credentials': credentials
    })


@login_required
def credential_detail(request, credential_id):
    """
    Consulter un credential en détail
    Cas d'utilisation 4: Holder - Consulter ses credentials
    """
    if not request.session.get('wallet_unlocked'):
        return redirect('ssi:unlock_wallet')
    
    try:
        credential = VerifiableCredential.objects.get(id=credential_id, holder=request.user.did)
    except VerifiableCredential.DoesNotExist:
        messages.error(request, 'Credential introuvable')
        return redirect('ssi:wallet')
    
    return render(request, 'ssi/credential_detail.html', {
        'credential': credential
    })


@login_required
@require_holder
def present_credential(request):
    """
    Présenter un credential avec divulgation sélective
    Cas d'utilisation 5: Holder - Présenter un credential (SD-JWT)
    """
    if not request.session.get('wallet_unlocked'):
        return redirect('ssi:unlock_wallet')
    
    did = request.user.did
    credentials = VerifiableCredential.objects.filter(holder=did, status='active')
    
    if request.method == 'POST':
        credential_ids = request.POST.getlist('credentials')
        verifier_did = request.POST.get('verifier_did')
        purpose = request.POST.get('purpose', '')
        
        # Récupérer les attributs à révéler pour chaque credential
        attributes_to_reveal = {}
        for cred_id in credential_ids:
            attrs = request.POST.getlist(f'attrs_{cred_id}')
            attributes_to_reveal[cred_id] = attrs
        
        try:
            verifier = DID.objects.get(did=verifier_did)
            
            presentation = PresentationManager.create_presentation(
                holder_did=did,
                holder_passphrase=request.session['wallet_passphrase'],
                credential_ids=credential_ids,
                attributes_to_reveal=attributes_to_reveal,
                verifier_did=verifier,
                purpose=purpose
            )
            
            messages.success(request, f'Présentation créée: {presentation.id}')
            return redirect('ssi:presentation_detail', presentation_id=presentation.id)
            
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/present_credential.html', {
        'credentials': credentials
    })


@login_required
def presentation_detail(request, presentation_id):
    """
    Détails d'une présentation
    """
    try:
        presentation = SelectivePresentation.objects.get(id=presentation_id, holder=request.user.did)
    except SelectivePresentation.DoesNotExist:
        messages.error(request, 'Présentation introuvable')
        return redirect('ssi:wallet')
    
    return render(request, 'ssi/presentation_detail.html', {
        'presentation': presentation
    })


@login_required
@require_holder
def history(request):
    """
    Consulter l'historique des opérations
    Cas d'utilisation 6: Holder - Consulter l'historique des opérations
    """
    if not request.session.get('wallet_unlocked'):
        return redirect('ssi:unlock_wallet')
    
    logs = AuditLog.objects.filter(user=request.user).order_by('-timestamp')
    
    return render(request, 'ssi/history.html', {
        'logs': logs
    })


# ============ ISSUER VIEWS (5 cas) ============

@login_required
@require_issuer
def issuer_dashboard(request):
    """
    Dashboard de l'Issuer
    """
    
    try:
        did = request.user.did
    except DID.DoesNotExist:
        did = None
    
    schemas = Schema.objects.filter(issuer=did).order_by('-created_at') if did else []
    issued_credentials = VerifiableCredential.objects.filter(issuer=did).order_by('-issued_at') if did else []
    
    # Calculer les statistiques
    active_count = sum(1 for c in issued_credentials if c.status == 'active')
    revoked_count = sum(1 for c in issued_credentials if c.status == 'revoked')
    
    # Calculer les holders servis et réputation
    from apps.accounts.models import CustomUser
    holders_count = CustomUser.objects.filter(user_type='holder').count()
    reputation_score = min(100, (active_count * 5) + (len(schemas) * 10))
    
    return render(request, 'ssi/issuer_dashboard.html', {
        'did': did,
        'schemas': schemas,
        'issued_credentials': issued_credentials,
        'active_count': active_count,
        'revoked_count': revoked_count,
        'holders_count': holders_count,
        'reputation_score': reputation_score
    })


@login_required
@require_issuer
def create_schema(request):
    """
    Créer un schéma
    Cas d'utilisation 1: Issuer - Créer un schéma
    """
    
    if request.method == 'POST':
        name = request.POST.get('name')
        version = request.POST.get('version', '1.0')
        description = request.POST.get('description', '')
        # Récupérer les attributs depuis les cases à cocher
        attributes = request.POST.getlist('attributes')
        attributes = [a.strip() for a in attributes if a.strip()]
        
        try:
            did = request.user.did
            schema = SchemaManager.create_schema(
                issuer_did=did,
                name=name,
                attributes=attributes,
                version=version,
                description=description
            )
            messages.success(request, f'Schéma créé: {schema.name} v{schema.version}')
            return redirect('ssi:list_schemas')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/create_schema.html')


@login_required
@require_issuer
def list_schemas(request):
    """
    Lister les schémas
    """
    
    did = request.user.did
    schemas = Schema.objects.filter(issuer=did).order_by('-created_at')
    
    return render(request, 'ssi/list_schemas.html', {
        'schemas': schemas
    })


@login_required
@require_issuer
def modify_schema(request, schema_id):
    """
    Modifier un schéma (nouvelle version)
    Cas d'utilisation 2: Issuer - Modifier un schéma
    """
    
    try:
        schema = Schema.objects.get(id=schema_id, issuer=request.user.did)
    except Schema.DoesNotExist:
        messages.error(request, 'Schéma introuvable')
        return redirect('ssi:list_schemas')
    
    if request.method == 'POST':
        attributes = request.POST.get('attributes', '').split(',')
        attributes = [a.strip() for a in attributes if a.strip()]
        version = request.POST.get('version')
        
        try:
            updated_schema = SchemaManager.update_schema(schema, attributes, version)
            messages.success(request, f'Schéma mis à jour: {updated_schema.name} v{updated_schema.version}')
            return redirect('ssi:list_schemas')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/modify_schema.html', {
        'schema': schema
    })


@login_required
@require_issuer
def issue_credential(request):
    """
    Émettre un credential
    Cas d'utilisation 3: Issuer - Émettre un credential (SD-JWT)
    """
    
    did = request.user.did
    schemas = Schema.objects.filter(issuer=did, is_active=True)
    
    if request.method == 'POST':
        schema_id = request.POST.get('schema')
        holder_did = request.POST.get('holder_did')
        expires_in_days = int(request.POST.get('expires_in_days', 365))
        issuer_passphrase = request.POST.get('issuer_passphrase')
        
        # Récupérer les données du credential
        schema = Schema.objects.get(id=schema_id)
        credential_data = {}
        for attr in schema.attributes:
            credential_data[attr] = request.POST.get(f'attr_{attr}')
        
        try:
            credential = CredentialManager.issue_credential(
                issuer_did=did,
                issuer_passphrase=issuer_passphrase,
                holder_did_value=holder_did,
                schema_id=schema_id,
                credential_data=credential_data,
                expires_in_days=expires_in_days
            )
            messages.success(request, f'Credential émis: {credential.id}')
            return redirect('ssi:issued_credentials')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/issue_credential.html', {
        'schemas': schemas
    })


@login_required
@require_issuer
def issued_credentials(request):
    """
    Consulter les credentials émis
    Cas d'utilisation 5: Issuer - Consulter les credentials émis
    """
    
    did = request.user.did
    credentials = VerifiableCredential.objects.filter(issuer=did).order_by('-issued_at')
    
    return render(request, 'ssi/issued_credentials.html', {
        'credentials': credentials
    })


@login_required
@require_issuer
def revoke_credential(request, credential_id):
    """
    Révoquer un credential
    Cas d'utilisation 4: Issuer - Révoquer un credential
    """
    
    try:
        credential = VerifiableCredential.objects.get(id=credential_id, issuer=request.user.did)
    except VerifiableCredential.DoesNotExist:
        messages.error(request, 'Credential introuvable')
        return redirect('ssi:issued_credentials')
    
    if request.method == 'POST':
        reason = request.POST.get('reason', '')
        issuer_passphrase = request.POST.get('issuer_passphrase')
        
        if not reason:
            messages.error(request, 'Veuillez fournir une raison pour la révocation')
            return render(request, 'ssi/revoke_credential.html', {
                'credential': credential
            })
        
        try:
            CredentialManager.revoke_credential(
                credential_id=credential_id,
                issuer_did=request.user.did,
                issuer_passphrase=issuer_passphrase,
                reason=reason
            )
            messages.success(request, f'Credential révoqué: {credential_id}')
            return redirect('ssi:issued_credentials')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/revoke_credential.html', {
        'credential': credential
    })


# ============ VERIFIER VIEWS (3 cas) ============

@login_required
@require_verifier
def verifier_dashboard(request):
    """
    Dashboard du Verifier
    """
    
    try:
        did = request.user.did
    except DID.DoesNotExist:
        did = None
    
    # Récupérer les demandes de présentation créées par ce verifier
    presentation_requests = PresentationRequest.objects.filter(verifier=did).order_by('-created_at') if did else []
    
    # Récupérer les présentations reçues (liées aux demandes acceptées)
    presentations = SelectivePresentation.objects.filter(
        holder__in=[req.target_holder for req in presentation_requests]
    ).order_by('-created_at') if did else []
    
    # Calculer les statistiques
    verifications_count = len(presentations)
    verified_count = sum(1 for p in presentations if p.verified)
    rejected_count = sum(1 for p in presentations if not p.verified and p.verification_details and p.verification_details.get('valid') == False)
    reputation_score = min(100, verifications_count * 10)
    
    # Récupérer les demandes récentes
    recent_requests = presentation_requests[:10]
    
    return render(request, 'ssi/verifier_dashboard.html', {
        'did': did,
        'presentation_requests': presentation_requests,
        'presentations': presentations,
        'recent_requests': recent_requests,
        'verifications_count': verifications_count,
        'verified_count': verified_count,
        'rejected_count': rejected_count,
        'reputation_score': reputation_score
    })


@login_required
@require_verifier
def request_presentation(request):
    """
    Demander une présentation
    Cas d'utilisation 1: Verifier - Demander une présentation
    """
    
    if request.method == 'POST':
        holder_did = request.POST.get('holder_did')
        purpose = request.POST.get('purpose', '')
        expires_in_hours = int(request.POST.get('expires_in_hours', 24))
        
        # Récupérer les exigences de schéma
        schema_requirements = {}
        for key in request.POST:
            if key.startswith('schema_'):
                schema_id = key.replace('schema_', '')
                attrs = request.POST.getlist(f'attrs_{schema_id}')
                schema_requirements[schema_id] = attrs
        
        try:
            holder = DID.objects.get(did=holder_did)
            presentation_request = PresentationManager.create_presentation_request(
                verifier_did=request.user.did,
                target_holder_did=holder,
                schema_requirements=schema_requirements,
                purpose=purpose,
                expires_in_hours=expires_in_hours
            )
            messages.success(request, f'Demande créée: {presentation_request.id}')
            return redirect('ssi:verifier_dashboard')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/request_presentation.html')


@login_required
@require_verifier
def verify_presentation(request, presentation_id):
    """
    Vérifier un credential/présentation
    Cas d'utilisation 2: Verifier - Vérifier un credential
    """
    
    try:
        presentation = SelectivePresentation.objects.get(id=presentation_id)
    except SelectivePresentation.DoesNotExist:
        messages.error(request, 'Présentation introuvable')
        return redirect('ssi:verifier_dashboard')
    
    if request.method == 'POST':
        result = PresentationManager.verify_presentation(presentation_id)
        
        if result['valid']:
            messages.success(request, result['reason'])
        else:
            messages.error(request, result['reason'])
        
        return redirect('ssi:verification_result', presentation_id=presentation_id)
    
    return render(request, 'ssi/verify_presentation.html', {
        'presentation': presentation
    })


@login_required
@require_verifier
def verification_result(request, presentation_id):
    """
    Consulter les résultats de vérification
    Cas d'utilisation 3: Verifier - Consulter les résultats de vérification
    """
    
    try:
        presentation = SelectivePresentation.objects.get(id=presentation_id, verifier=request.user.did)
    except SelectivePresentation.DoesNotExist:
        messages.error(request, 'Présentation introuvable')
        return redirect('ssi:verifier_dashboard')
    
    return render(request, 'ssi/verification_result.html', {
        'presentation': presentation
    })


# ============ API ENDPOINTS ============

@login_required
def api_resolve_did(request, did_value):
    """
    API pour résoudre un DID
    """
    did_document = DIDManager.resolve_did(did_value)
    
    if did_document:
        return JsonResponse({
            "did": did_value,
            "didDocument": did_document,
            "resolved": True
        })
    else:
        return JsonResponse({
            "did": did_value,
            "error": "DID not found",
            "resolved": False
        }, status=404)


@login_required
def export_credential(request, credential_id):
    """
    Exporter un credential en JSON
    """
    try:
        credential = VerifiableCredential.objects.get(id=credential_id, holder=request.user.did)
        import json
        return JsonResponse({
            "credential": credential.credential_data,
            "exported": True
        })
    except VerifiableCredential.DoesNotExist:
        return JsonResponse({"error": "Credential not found"}, status=404)


@login_required
def export_presentation(request, presentation_id):
    """
    Exporter une présentation en JSON
    """
    try:
        presentation = SelectivePresentation.objects.get(id=presentation_id, holder=request.user.did)
        import json
        return JsonResponse({
            "presentation": presentation.presentation_data,
            "exported": True
        })
    except SelectivePresentation.DoesNotExist:
        return JsonResponse({"error": "Presentation not found"}, status=404)


@login_required
def my_presentations(request):
    """
    Liste des présentations créées par le holder
    """
    try:
        did = request.user.did
        presentations = SelectivePresentation.objects.filter(holder=did).order_by('-created_at')
        return render(request, 'ssi/my_presentations.html', {'presentations': presentations})
    except DID.DoesNotExist:
        return render(request, 'ssi/my_presentations.html', {'presentations': []})


@login_required
def presentation_requests(request):
    """
    Liste des demandes de présentation reçues
    """
    try:
        did = request.user.did
        requests = PresentationRequest.objects.filter(target_holder=did).order_by('-created_at')
        return render(request, 'ssi/presentation_requests.html', {'requests': requests})
    except DID.DoesNotExist:
        return render(request, 'ssi/presentation_requests.html', {'requests': []})


@login_required
def respond_presentation_request(request, request_id):
    """
    Répondre à une demande de présentation
    Holder peut accepter ou rejeter la demande
    """
    try:
        did = request.user.did
        presentation_request = PresentationRequest.objects.get(id=request_id, target_holder=did)
        
        # Vérifier que la demande est toujours valide
        if presentation_request.status != 'pending':
            messages.warning(request, 'Cette demande n\'est plus en attente')
            return redirect('ssi:presentation_requests')
        
        if presentation_request.expires_at < timezone.now():
            presentation_request.status = 'expired'
            presentation_request.save()
            messages.warning(request, 'Cette demande a expiré')
            return redirect('ssi:presentation_requests')
        
        # Récupérer les credentials disponibles du holder qui correspondent aux schémas demandés
        from apps.ssi.models import VerifiableCredential, Schema
        available_credentials = []
        
        for schema_id, attrs in presentation_request.schema_requirements.items():
            try:
                schema = Schema.objects.get(id=schema_id)
                credentials = VerifiableCredential.objects.filter(
                    holder=did,
                    schema=schema,
                    status='active'
                )
                for cred in credentials:
                    available_credentials.append({
                        'credential': cred,
                        'schema': schema,
                        'required_attrs': attrs
                    })
            except Schema.DoesNotExist:
                continue
        
        return render(request, 'ssi/respond_presentation_request.html', {
            'request': presentation_request,
            'available_credentials': available_credentials
        })
        
    except PresentationRequest.DoesNotExist:
        messages.error(request, 'Demande introuvable')
        return redirect('ssi:presentation_requests')
    except DID.DoesNotExist:
        messages.error(request, 'Vous devez avoir un DID pour répondre aux demandes')
        return redirect('ssi:create_did')


@login_required
def accept_presentation_request(request, request_id):
    """
    Accepter une demande de présentation et créer la présentation sélective
    """
    if request.method != 'POST':
        return redirect('ssi:presentation_requests')
    
    try:
        did = request.user.did
        presentation_request = PresentationRequest.objects.get(id=request_id, target_holder=did)
        
        if presentation_request.status != 'pending':
            messages.warning(request, 'Cette demande n\'est plus en attente')
            return redirect('ssi:presentation_requests')
        
        # Récupérer les credentials sélectionnés
        credential_ids = request.POST.getlist('credentials')
        if not credential_ids:
            messages.error(request, 'Vous devez sélectionner au moins un credential')
            return redirect('ssi:respond_presentation_request', request_id=request_id)
        
        # Vérifier que le wallet est déverrouillé
        if not request.session.get('wallet_unlocked'):
            messages.warning(request, 'Vous devez déverrouiller votre wallet')
            return redirect('ssi:unlock_wallet')
        
        passphrase = request.session.get('wallet_passphrase')
        if not passphrase:
            messages.error(request, 'Session wallet expirée')
            return redirect('ssi:unlock_wallet')
        
        # Créer la présentation sélective
        from apps.ssi.services import PresentationManager
        presentation = PresentationManager.create_presentation(
            holder_did=did,
            holder_passphrase=passphrase,
            credential_ids=credential_ids
        )
        
        # Lier la présentation à la demande
        presentation_request.presentation = presentation
        presentation_request.status = 'accepted'
        presentation_request.save()
        
        # Notifier le verifier
        from apps.ssi.services_extra import NotificationService
        NotificationService.notify_presentation_verified(presentation)
        
        messages.success(request, 'Présentation créée et envoyée avec succès')
        return redirect('ssi:presentation_detail', presentation_id=presentation.id)
        
    except PresentationRequest.DoesNotExist:
        messages.error(request, 'Demande introuvable')
        return redirect('ssi:presentation_requests')
    except Exception as e:
        messages.error(request, f'Erreur lors de la création de la présentation: {str(e)}')
        return redirect('ssi:presentation_requests')


@login_required
def reject_presentation_request(request, request_id):
    """
    Rejeter une demande de présentation
    """
    if request.method != 'POST':
        return redirect('ssi:presentation_requests')
    
    try:
        did = request.user.did
        presentation_request = PresentationRequest.objects.get(id=request_id, target_holder=did)
        
        if presentation_request.status != 'pending':
            messages.warning(request, 'Cette demande n\'est plus en attente')
            return redirect('ssi:presentation_requests')
        
        presentation_request.status = 'rejected'
        presentation_request.save()
        
        messages.success(request, 'Demande rejetée')
        return redirect('ssi:presentation_requests')
        
    except PresentationRequest.DoesNotExist:
        messages.error(request, 'Demande introuvable')
        return redirect('ssi:presentation_requests')



@login_required
def schema_detail(request, schema_id):
    """
    Détails d'un schéma
    """
    try:
        schema = Schema.objects.get(id=schema_id)
        return render(request, 'ssi/schema_detail.html', {'schema': schema})
    except Schema.DoesNotExist:
        messages.error(request, 'Schéma introuvable')
        return redirect('ssi:list_schemas')


@login_required
@require_issuer
def archive_schema(request, schema_id):
    """
    Archiver un schéma (désactivation)
    """
    try:
        schema = Schema.objects.get(id=schema_id, issuer=request.user.did)
        schema.is_active = False
        schema.save()
        messages.success(request, f'Schéma {schema.name} archivé')
        return redirect('ssi:list_schemas')
    except Schema.DoesNotExist:
        messages.error(request, 'Schéma introuvable')
        return redirect('ssi:list_schemas')


@login_required
@require_verifier
def verify_credential(request):
    """
    Vérification d'un credential
    """
    if request.method == 'POST':
        credential_data = request.POST.get('credential_data')
        # Logique de vérification du credential
        try:
            import json
            credential_json = json.loads(credential_data)
            # Vérification de la signature et de l'expiration
            is_valid = CredentialManager.verify_credential(credential_json)
            
            if is_valid:
                messages.success(request, 'Credential valide')
            else:
                messages.error(request, 'Credential invalide')
        except Exception as e:
            messages.error(request, f'Erreur de vérification: {str(e)}')
    
    return render(request, 'ssi/verify_credential.html')


@login_required
@require_verifier
def verification_history(request):
    """
    Historique des vérifications effectuées
    """
    try:
        did = request.user.did
        verifications = SelectivePresentation.objects.filter(verifier=did).order_by('-created_at')
        return render(request, 'ssi/verification_history.html', {'verifications': verifications})
    except DID.DoesNotExist:
        return render(request, 'ssi/verification_history.html', {'verifications': []})


@login_required
def generate_qrcode(request):
    """
    Génère un QR code pour le DID de l'utilisateur
    """
    try:
        did = request.user.did
        import qrcode
        from io import BytesIO
        from django.http import HttpResponse
        
        # Créer le QR code
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=4,
        )
        qr.add_data(did.did)
        qr.make(fit=True)
        
        # Créer l'image avec les couleurs personnalisées
        img = qr.make_image(fill_color="#0066cc", back_color="#ffffff")
        
        # Sauvegarder dans un buffer
        buffer = BytesIO()
        img.save(buffer, format='PNG')
        buffer.seek(0)
        
        # Retourner l'image
        response = HttpResponse(buffer.getvalue(), content_type='image/png')
        response['Content-Disposition'] = f'attachment; filename="qrcode_did_{did.did.split(":")[-1]}.png"'
        return response
        
    except DID.DoesNotExist:
        return redirect('ssi:create_did')


@login_required
def my_did(request):
    """
    Affichage du DID et du DID Document
    """
    try:
        did = request.user.did
        did_document = did.did_document
        return render(request, 'ssi/my_did.html', {'did': did, 'did_document': did_document})
    except DID.DoesNotExist:
        return redirect('ssi:create_did')


@login_required
def verify_did(request):
    """
    Vérification qu'un DID existe et est actif
    """
    if request.method == 'POST':
        did_value = request.POST.get('did')
        did_document = DIDManager.resolve_did(did_value)
        
        if did_document:
            messages.success(request, f'DID {did_value} valide et actif')
        else:
            messages.error(request, f'DID {did_value} introuvable ou inactif')
    
    return render(request, 'ssi/verify_did.html')


@login_required
def deactivate_did(request):
    """
    Désactivation du DID (suppression logique)
    """
    if request.method == 'POST':
        try:
            did = request.user.did
            did.is_active = False
            did.save()
            messages.success(request, 'DID désactivé')
            return redirect('ssi:holder_dashboard')
        except DID.DoesNotExist:
            messages.error(request, 'DID introuvable')
            return redirect('ssi:holder_dashboard')
    
    return render(request, 'ssi/deactivate_did.html')


@login_required
def api_verify_did(request, did_value):
    """
    API pour vérifier l'existence d'un DID
    """
    did_document = DIDManager.resolve_did(did_value)
    
    if did_document:
        return JsonResponse({
            "did": did_value,
            "exists": True,
            "active": True
        })
    else:
        return JsonResponse({
            "did": did_value,
            "exists": False,
            "active": False
        }, status=404)


@login_required
def api_verify_signature(request):
    """
    API pour vérifier une signature avec une clé publique
    """
    if request.method == 'POST':
        import json
        data = json.loads(request.body)
        signature = data.get('signature')
        message = data.get('message')
        public_key = data.get('public_key')
        
        # Logique de vérification de signature
        is_valid = SSICrypto.verify_signature(message, signature, public_key)
        
        return JsonResponse({
            "valid": is_valid
        })
    
    return JsonResponse({"error": "Invalid request"}, status=400)


@login_required
def api_verify_credential(request):
    """
    API pour vérifier un credential W3C VC
    """
    if request.method == 'POST':
        import json
        credential_data = json.loads(request.body)
        
        try:
            is_valid = CredentialManager.verify_credential(credential_data)
            return JsonResponse({
                "valid": is_valid
            })
        except Exception as e:
            return JsonResponse({
                "valid": False,
                "error": str(e)
            }, status=400)
    
    return JsonResponse({"error": "Invalid request"}, status=400)


@login_required
def api_verify_presentation(request):
    """
    API pour vérifier une présentation SD-JWT
    """
    if request.method == 'POST':
        import json
        presentation_data = json.loads(request.body)
        
        try:
            is_valid = PresentationManager.verify_presentation(presentation_data)
            return JsonResponse({
                "valid": is_valid
            })
        except Exception as e:
            return JsonResponse({
                "valid": False,
                "error": str(e)
            }, status=400)
    
    return JsonResponse({"error": "Invalid request"}, status=400)


@login_required
def api_check_revocation(request):
    """
    API pour vérifier la révocation d'un credential
    """
    if request.method == 'POST':
        import json
        data = json.loads(request.body)
        credential_id = data.get('credential_id')
        
        try:
            credential = VerifiableCredential.objects.get(id=credential_id)
            is_revoked = credential.status == 'revoked'
            
            return JsonResponse({
                "revoked": is_revoked,
                "status": credential.status
            })
        except VerifiableCredential.DoesNotExist:
            return JsonResponse({
                "revoked": False,
                "error": "Credential not found"
            }, status=404)


# Modules 7-11: Recherche, Sécurité, Export, Tests, Accessibilité

@login_required
def search(request):
    """
    Recherche dans le système SSI
    Module 7: Recherche
    """
    query = request.GET.get('q', '')
    search_type = request.GET.get('type', 'all')
    
    results = []
    
    if query:
        if search_type in ['all', 'credentials']:
            credentials = VerifiableCredential.objects.filter(
                schema__name__icontains=query
            )[:20]
            for c in credentials:
                results.append({
                    'type': 'credential',
                    'id': c.id,
                    'name': c.schema.name,
                    'url': f'/ssi/holder/credential/{c.id}/'
                })
        
        if search_type in ['all', 'schemas']:
            schemas = Schema.objects.filter(name__icontains=query)[:20]
            for s in schemas:
                results.append({
                    'type': 'schema',
                    'id': s.id,
                    'name': s.name,
                    'url': f'/ssi/issuer/schema/{s.id}/'
                })
        
        if search_type in ['all', 'presentations']:
            presentations = SelectivePresentation.objects.filter(
                id__icontains=query
            )[:20]
            for p in presentations:
                results.append({
                    'type': 'presentation',
                    'id': p.id,
                    'name': f'Présentation {p.id}',
                    'url': f'/ssi/holder/presentation/{p.id}/'
                })
        
        if search_type in ['all', 'users']:
            from apps.accounts.models import CustomUser
            users = CustomUser.objects.filter(username__icontains=query)[:20]
            for u in users:
                results.append({
                    'type': 'user',
                    'id': u.id,
                    'name': u.username,
                    'url': f'/admin_dashboard/users/{u.id}/'
                })
    
    return render(request, 'ssi/search.html', {'results': results, 'query': query, 'type': search_type})


@login_required
def help(request):
    """
    Page d'aide
    Module 11: Accessibilité
    """
    return render(request, 'ssi/help.html')


@login_required
def about(request):
    """
    Page à propos
    Module 11: Accessibilité
    """
    return render(request, 'ssi/about.html')


@login_required
def faq(request):
    """
    Page FAQ
    Module 11: Accessibilité
    """
    return render(request, 'ssi/faq.html')


@login_required
def contact(request):
    """
    Page de contact
    Module 11: Accessibilité
    """
    if request.method == 'POST':
        name = request.POST.get('name')
        email = request.POST.get('email')
        subject = request.POST.get('subject')
        message = request.POST.get('message')
        
        # Simuler l'envoi du message
        messages.success(request, 'Message envoyé avec succès')
        return redirect('ssi:contact')
    
    return render(request, 'ssi/contact.html')


@login_required
def privacy(request):
    """
    Page de politique de confidentialité
    Module 10: Sécurité
    """
    return render(request, 'ssi/privacy.html')


@login_required
def terms(request):
    """
    Page de conditions d'utilisation
    Module 10: Sécurité
    """
    return render(request, 'ssi/terms.html')


@login_required
def notifications(request):
    """
    Page de notifications
    Module 7: Recherche
    """
    return render(request, 'ssi/notifications.html')

# Vues supplémentaires pour la gestion du wallet et des credentials

@login_required
def wallet_settings(request):
    """
    Paramètres du wallet SSI
    """
    return render(request, 'ssi/wallet_settings.html')

@login_required
def wallet_backup(request):
    """
    Sauvegarde du wallet
    """
    if request.method == 'POST':
        # Logique de sauvegarde
        pass
    return render(request, 'ssi/wallet_backup.html')

@login_required
def wallet_import(request):
    """
    Import de credential
    """
    if request.method == 'POST':
        # Logique d'import
        pass
    return render(request, 'ssi/wallet_import.html')

@login_required
def wallet_export(request):
    """
    Export de credential
    """
    if request.method == 'POST':
        # Logique d'export
        pass
    return render(request, 'ssi/wallet_export.html')

@login_required
def did_rotate(request):
    """
    Rotation du DID
    """
    if request.method == 'POST':
        # Logique de rotation
        pass
    return render(request, 'ssi/did_rotate.html')

@login_required
def did_recover(request):
    """
    Récupération du DID
    """
    if request.method == 'POST':
        # Logique de récupération
        pass
    return render(request, 'ssi/did_recover.html')

@login_required
def did_export(request):
    """
    Export du DID
    """
    if request.method == 'POST':
        # Logique d'export
        pass
    return render(request, 'ssi/did_export.html')

@login_required
def credential_share(request, credential_id):
    """
    Partage d'un credential
    """
    if request.method == 'POST':
        # Logique de partage
        pass
    return render(request, 'ssi/credential_share.html')

@login_required
def credential_verify(request, credential_id):
    """
    Vérification d'un credential
    """
    if request.method == 'POST':
        # Logique de vérification
        pass
    return render(request, 'ssi/credential_verify.html')

@login_required
def credential_archive(request, credential_id):
    """
    Archivage d'un credential
    """
    if request.method == 'POST':
        # Logique d'archivage
        pass
    return render(request, 'ssi/credential_archive.html')

@login_required
def credential_delete(request, credential_id):
    """
    Suppression d'un credential
    """
    if request.method == 'POST':
        # Logique de suppression
        pass
    return render(request, 'ssi/credential_delete.html')

@login_required
def credential_update(request, credential_id):
    """
    Mise à jour d'un credential
    """
    if request.method == 'POST':
        # Logique de mise à jour
        pass
    return render(request, 'ssi/credential_update.html')

@login_required
def credential_restore(request, credential_id):
    """
    Restauration d'un credential
    """
    if request.method == 'POST':
        # Logique de restauration
        pass
    return render(request, 'ssi/credential_restore.html')

@login_required
def credential_history(request):
    """
    Historique des credentials
    """
    return render(request, 'ssi/credential_history.html')

@login_required
def credential_verify_status(request):
    """
    Statut de vérification des credentials
    """
    return render(request, 'ssi/credential_verify_status.html')

@login_required
def schema_archive(request, schema_id):
    """
    Archivage d'un schéma
    """
    if request.method == 'POST':
        # Logique d'archivage
        pass
    return render(request, 'ssi/schema_archive.html')

@login_required
def schema_delete(request, schema_id):
    """
    Suppression d'un schéma
    """
    if request.method == 'POST':
        # Logique de suppression
        pass
    return render(request, 'ssi/schema_delete.html')

@login_required
def schema_update(request, schema_id):
    """
    Mise à jour d'un schéma
    """
    if request.method == 'POST':
        # Logique de mise à jour
        pass
    return render(request, 'ssi/schema_update.html')

@login_required
def schema_history(request):
    """
    Historique des schémas
    """
    return render(request, 'ssi/schema_history.html')

@login_required
def schema_verify_status(request):
    """
    Statut de vérification des schémas
    """
    return render(request, 'ssi/schema_verify_status.html')

@login_required
def presentation_share(request, presentation_id):
    """
    Partage d'une présentation
    """
    if request.method == 'POST':
        # Logique de partage
        pass
    return render(request, 'ssi/presentation_share.html')

@login_required
def presentation_verify(request, presentation_id):
    """
    Vérification d'une présentation
    """
    if request.method == 'POST':
        # Logique de vérification
        pass
    return render(request, 'ssi/presentation_verify.html')

@login_required
def presentation_delete(request, presentation_id):
    """
    Suppression d'une présentation
    """
    if request.method == 'POST':
        # Logique de suppression
        pass
    return render(request, 'ssi/presentation_delete.html')

@login_required
def presentation_update(request, presentation_id):
    """
    Mise à jour d'une présentation
    """
    if request.method == 'POST':
        # Logique de mise à jour
        pass
    return render(request, 'ssi/presentation_update.html')

@login_required
def presentation_verify_status(request):
    """
    Statut de vérification des présentations
    """
    return render(request, 'ssi/presentation_verify_status.html')


# ==================== Notifications ====================

@login_required
def notifications(request):
    """
    Liste des notifications de l'utilisateur
    """
    notifications = request.user.notifications.all()
    unread_count = NotificationService.get_unread_count(request.user)
    
    return render(request, 'ssi/notifications.html', {
        'notifications': notifications,
        'unread_count': unread_count
    })


@login_required
def mark_notification_read(request, notification_id):
    """
    Marque une notification comme lue
    """
    notification = get_object_or_404(
        Notification,
        id=notification_id,
        user=request.user
    )
    
    notification.mark_as_read()
    
    return JsonResponse({
        'success': True,
        'unread_count': NotificationService.get_unread_count(request.user)
    })


@login_required
def mark_all_notifications_read(request):
    """
    Marque toutes les notifications comme lues
    """
    NotificationService.mark_all_as_read(request.user)
    
    return JsonResponse({
        'success': True,
        'unread_count': 0
    })


@login_required
def delete_notification(request, notification_id):
    """
    Supprime une notification
    """
    notification = get_object_or_404(
        Notification,
        id=notification_id,
        user=request.user
    )
    
    notification.delete()
    
    return JsonResponse({
        'success': True
    })
