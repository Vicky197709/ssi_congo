"""
Views for SSI app - All 18 use cases
Holder (6): Create DID, Manage Wallet, Receive Credential, View Credentials, Present Credential, View History
Issuer (5): Create Schema, Modify Schema, Issue Credential, Revoke Credential, View Issued Credentials
Verifier (3): Request Presentation, Verify Credential, View Verification Results
"""
import json
from django.shortcuts import render, redirect, get_object_or_404, reverse
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from django.http import JsonResponse, HttpResponse
from django.utils.html import escape
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.core.exceptions import ValidationError
from .models import (
    DID, Schema, VerifiableCredential, SelectivePresentation,
    PresentationRequest, CredentialRequest, CredentialFolder,
    AuditLog, Notification
)
from .services import (
    DIDManager, SchemaManager, CredentialManager, PresentationManager,
    schema_attribute_names, validate_schema_data
)
from .services_extra import NotificationService
from .services_extra.analytics import AnalyticsService
from .crypto import SSICrypto
from apps.accounts.permissions import (
    require_holder, require_issuer, require_verifier, require_admin,
    require_trust_anchor
)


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
    
    # Demandes de présentation en attente (preuves demandées au holder)
    pending_proof_requests = []
    if did:
        for pr in PresentationRequest.objects.filter(
            target_holder=did, status='pending'
        ).order_by('-created_at')[:5]:
            pending_proof_requests.append({
                'id': pr.id,
                'verifier': pr.verifier.did if pr.verifier else 'Inconnu',
                'attributes_count': sum(
                    len(v) for v in (pr.schema_requirements or {}).values()
                ),
            })
    
    # Activité récente du holder
    recent_activities = AuditLog.objects.filter(user=request.user).order_by('-timestamp')[:6]
    
    return render(request, 'ssi/holder_dashboard.html', {
        'did': did,
        'credentials': credentials,
        'user_type': 'holder',
        'active_count': active_count,
        'expired_count': expired_count,
        'revoked_count': revoked_count,
        'presentations_count': presentations_count,
        'reputation_score': reputation_score,
        'presentation_requests': pending_proof_requests,
        'recent_activities': recent_activities,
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
def unlock_wallet(request):
    """
    Déverrouiller le wallet avec la passphrase
    """
    if request.method == 'POST':
        passphrase = request.POST.get('passphrase')
        
        try:
            did = request.user.did
            
            # Vérifier la passphrase
            private_key = did.get_private_key(passphrase)
            
            if private_key and private_key.strip():
                request.session['wallet_unlocked'] = True
                request.session['wallet_unlocked_at'] = timezone.now().timestamp()
                request.session['wallet_passphrase'] = passphrase  # Stocker pour usage ultérieur
                
                # Sauvegarder la session explicitement
                request.session.save()
                
                # Log de succès
                AuditLog.log(
                    user=request.user,
                    action='WALLET_UNLOCK',
                    details='Wallet déverrouillé avec succès',
                    request=request
                )
                
                # Réinitialiser les échecs
                from apps.admin_dashboard.security_service import SecurityService
                SecurityService.clear_failed_login_attempts(request.user, get_client_ip(request))
                
                # Récupérer la page de retour si une demande de présentation est en attente
                next_url = request.session.pop('pending_presentation_request_id', None)
                
                # Rediriger vers la page adaptée au rôle
                if request.user.user_type == 'issuer':
                    return redirect('ssi:issuer_dashboard')
                elif request.user.user_type == 'verifier':
                    return redirect('ssi:verifier_dashboard')
                elif request.user.user_type == 'holder':
                    if next_url:
                        from django.urls import reverse
                        return redirect('ssi:respond_presentation_request', request_id=next_url)
                    return redirect('ssi:wallet')
                return redirect('home')
            else:
                # Échec de déverrouillage
                messages.error(request, 'Passphrase incorrecte')
                
                # Détecter les échecs répétés
                from apps.admin_dashboard.security_service import SecurityService
                SecurityService.detect_multiple_failed_wallet_unlocks(request.user)
                
                AuditLog.log(
                    user=request.user,
                    action='WALLET_UNLOCK_FAILED',
                    details='Échec de déverrouillage du wallet',
                    request=request
                )
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/unlock_wallet.html')


@login_required
@require_holder
def wallet(request):
    """
    Gestion du portefeuille, organisé par dossiers
    Cas d'utilisation 2: Holder - Gérer son portefeuille
    """
    if not request.session.get('wallet_unlocked'):
        return redirect('ssi:unlock_wallet')
    
    did = request.user.did
    
    # Dossiers du holder
    folders = CredentialFolder.objects.filter(holder=did).order_by('name')
    
    # Filtre par dossier (?folder=<id> ou ?folder=none pour "sans dossier")
    folder_param = request.GET.get('folder', '')
    credentials = VerifiableCredential.objects.filter(holder=did)
    current_folder = None
    
    if folder_param == 'none':
        credentials = credentials.filter(folder__isnull=True)
    elif folder_param:
        current_folder = folders.filter(id=folder_param).first()
        if current_folder is None:
            messages.warning(request, 'Dossier introuvable')
            return redirect('ssi:wallet')
        credentials = credentials.filter(folder=current_folder)
    
    credentials = credentials.order_by('-issued_at')
    
    # Nombre de credentials par dossier (pour l'affichage)
    folder_counts = {
        str(f.id): VerifiableCredential.objects.filter(holder=did, folder=f).count()
        for f in folders
    }
    unfiled_count = VerifiableCredential.objects.filter(holder=did, folder__isnull=True).count()
    
    return render(request, 'ssi/wallet.html', {
        'did': did,
        'credentials': credentials,
        'folders': folders,
        'folder_counts': folder_counts,
        'unfiled_count': unfiled_count,
        'current_folder': current_folder,
        'current_folder_id': folder_param,
    })


@login_required
def credential_detail(request, credential_id):
    """
    Consulter un credential en détail
    - Holder: son propre credential (wallet déverrouillé)
    - Issuer: un credential qu'il a émis (pour vérification / suivi)
    """
    try:
        credential = VerifiableCredential.objects.select_related(
            'issuer', 'holder', 'schema', 'folder'
        ).get(id=credential_id)
    except (VerifiableCredential.DoesNotExist, ValueError, TypeError):
        messages.error(request, 'Credential introuvable')
        return redirect('ssi:wallet')
    
    is_holder = hasattr(request.user, 'did') and credential.holder == request.user.did
    is_issuer = hasattr(request.user, 'did') and credential.issuer == request.user.did
    
    if not (is_holder or is_issuer):
        messages.error(request, 'Credential introuvable')
        return redirect('ssi:wallet')
    
    if is_holder and not request.session.get('wallet_unlocked'):
        return redirect('ssi:unlock_wallet')
    
    return render(request, 'ssi/credential_detail.html', {
        'credential': credential,
        'is_holder': is_holder,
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
    Détails d'une présentation (attributs révélés en clair)
    """
    try:
        presentation = SelectivePresentation.objects.get(id=presentation_id, holder=request.user.did)
    except (SelectivePresentation.DoesNotExist, ValueError, TypeError):
        messages.error(request, 'Présentation introuvable')
        return redirect('ssi:wallet')
    
    # Attributs révélés (en clair) par credential
    revealed_all = (presentation.presentation_data or {}).get('revealed_claims', {}) or {}
    revealed_by_credential = []
    for cred in presentation.credentials.all():
        revealed_by_credential.append({
            'credential': cred,
            'revealed': revealed_all.get(str(cred.id), {}) or {},
        })
    
    return render(request, 'ssi/presentation_detail.html', {
        'presentation': presentation,
        'revealed_by_credential': revealed_by_credential,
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
@require_trust_anchor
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
@require_trust_anchor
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
@require_trust_anchor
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
@require_trust_anchor
@require_issuer
def issue_credential(request):
    """
    Émettre un credential
    Cas d'utilisation 3: Issuer - Émettre un credential (SD-JWT)
    """
    
    did = request.user.did
    schemas = Schema.objects.filter(issuer=did, is_active=True)
    
    # Normaliser les attributs pour l'affichage (chaînes ou dicts)
    schemas_payload = [
        {
            'id': str(s.id),
            'name': s.name,
            'version': s.version,
            'attributes': schema_attribute_names(s),
        }
        for s in schemas
    ]
    
    if request.method == 'POST':
        schema_id = request.POST.get('schema')
        holder_did = request.POST.get('holder_did', '').strip()
        issuer_passphrase = request.POST.get('issuer_passphrase')
        
        try:
            expires_in_days = int(request.POST.get('expires_in_days', 365))
        except (TypeError, ValueError):
            expires_in_days = 365
        
        try:
            schema = Schema.objects.get(id=schema_id, issuer=did, is_active=True)
        except (Schema.DoesNotExist, ValueError, TypeError):
            messages.error(request, 'Schéma introuvable')
            return render(request, 'ssi/issue_credential.html', {'schemas': schemas_payload})
        
        # Récupérer les données du credential (attributs normalisés)
        credential_data = {
            attr: request.POST.get(f'attr_{attr}', '')
            for attr in schema_attribute_names(schema)
        }
        
        try:
            credential = CredentialManager.issue_credential(
                issuer_did=did,
                issuer_passphrase=issuer_passphrase,
                holder_did_value=holder_did,
                schema_id=str(schema.id),
                credential_data=credential_data,
                expires_in_days=expires_in_days
            )
            messages.success(request, f'Credential émis: {credential.id}')
            return redirect('ssi:issued_credentials')
        except ValidationError as e:
            messages.error(request, f'Erreur de validation: {str(e)}')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/issue_credential.html', {
        'schemas': schemas_payload
    })


@login_required
@require_trust_anchor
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
@require_trust_anchor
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
@require_trust_anchor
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
    
    # Récupérer les présentations qui ont été envoyées À ce verifier
    presentations = SelectivePresentation.objects.filter(verifier=did).order_by('-created_at') if did else []
    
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
@require_trust_anchor
@require_verifier
def request_presentation(request):
    """
    Demander une présentation
    Cas d'utilisation 1: Verifier - Demander une présentation
    """
    
    # Récupérer tous les schémas actifs pour affichage (attributs normalisés)
    all_schemas = [
        {
            'id': str(s.id),
            'name': s.name,
            'version': s.version,
            'attributes': schema_attribute_names(s),
        }
        for s in Schema.objects.filter(is_active=True).order_by('name')
    ]
    
    if request.method == 'POST':
        holder_did = request.POST.get('holder_did', '').strip()
        purpose = request.POST.get('purpose', '')
        try:
            expires_in_hours = int(request.POST.get('expires_in_hours', 24))
        except (TypeError, ValueError):
            expires_in_hours = 24
        
        # Récupérer les exigences: schémas cochés + attributs cochés
        schema_requirements = {}
        for key in request.POST:
            if key.startswith('schema_') and key != 'schema_requirements':
                schema_id = key.replace('schema_', '', 1)
                attrs = request.POST.getlist(f'attrs_{schema_id}')
                attrs = [a.strip() for a in attrs if a and a.strip()]
                if attrs:  # Ne pas inclure les schémas sans attributs sélectionnés
                    schema_requirements[schema_id] = attrs
        
        if not schema_requirements:
            messages.error(request, 'Veuillez sélectionner au moins un schéma et ses attributs')
            return render(request, 'ssi/request_presentation.html', {'all_schemas': all_schemas})
        
        try:
            holder = DID.objects.get(did=holder_did, is_active=True)
            
            # Vérifier que les attributs demandés existent bien dans chaque schéma
            for schema_id, attrs in schema_requirements.items():
                try:
                    schema = Schema.objects.get(id=schema_id)
                except (Schema.DoesNotExist, ValueError, TypeError):
                    messages.error(request, f'Schéma introuvable: {schema_id}')
                    return render(request, 'ssi/request_presentation.html', {'all_schemas': all_schemas})
                valid_names = schema_attribute_names(schema)
                invalid = [a for a in attrs if a not in valid_names]
                if invalid:
                    messages.error(
                        request,
                        f'Attributs invalides pour {schema.name}: {", ".join(invalid)}'
                    )
                    return render(request, 'ssi/request_presentation.html', {'all_schemas': all_schemas})
            
            presentation_request = PresentationManager.create_presentation_request(
                verifier_did=request.user.did,
                target_holder_did=holder,
                schema_requirements=schema_requirements,
                purpose=purpose,
                expires_in_hours=expires_in_hours
            )
            messages.success(request, f'Demande créée: {presentation_request.id}')
            return redirect('ssi:verifier_dashboard')
        except DID.DoesNotExist:
            messages.error(request, 'Holder DID introuvable')
        except ValidationError as e:
            messages.error(request, f'Erreur de validation: {str(e)}')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/request_presentation.html', {'all_schemas': all_schemas})


@login_required
@require_trust_anchor
@require_verifier
def verify_presentation(request, presentation_id):
    """
    Vérifier un credential/présentation
    Cas d'utilisation 2: Verifier - Vérifier un credential
    """
    
    try:
        presentation = SelectivePresentation.objects.get(id=presentation_id, verifier=request.user.did)
    except (SelectivePresentation.DoesNotExist, ValueError, TypeError):
        messages.error(request, 'Présentation introuvable')
        return redirect('ssi:verifier_dashboard')
    
    if request.method == 'POST':
        result = PresentationManager.verify_presentation(str(presentation.id))
        
        if result['valid']:
            messages.success(request, result['reason'])
        else:
            messages.error(request, result['reason'])
        
        return redirect('ssi:verification_result', presentation_id=presentation.id)
    
    # Attributs révélés (en clair) par credential: SEULEMENT ce qui a été présenté
    revealed_all = (presentation.presentation_data or {}).get('revealed_claims', {}) or {}
    revealed_by_credential = []
    for cred in presentation.credentials.all():
        revealed_by_credential.append({
            'credential': cred,
            'revealed': revealed_all.get(str(cred.id), {}) or {},
        })
    
    return render(request, 'ssi/verify_presentation.html', {
        'presentation': presentation,
        'revealed_by_credential': revealed_by_credential,
    })


@login_required
@require_trust_anchor
@require_verifier
def verification_result(request, presentation_id):
    """
    Consulter les résultats de vérification
    Cas d'utilisation 3: Verifier - Consulter les résultats de vérification
    """
    
    try:
        presentation = SelectivePresentation.objects.get(id=presentation_id, verifier=request.user.did)
    except (SelectivePresentation.DoesNotExist, ValueError, TypeError):
        messages.error(request, 'Présentation introuvable')
        return redirect('ssi:verifier_dashboard')
    
    # Attributs transmis au vérificateur, credential par credential
    revealed_all = (presentation.presentation_data or {}).get('revealed_claims', {}) or {}
    revealed_by_credential = []
    for cred in presentation.credentials.all():
        revealed_by_credential.append({
            'credential': cred,
            'revealed': revealed_all.get(str(cred.id), {}) or {},
        })

    return render(request, 'ssi/verification_result.html', {
        'presentation': presentation,
        'revealed_by_credential': revealed_by_credential,
    })


# ============ API ENDPOINTS ============

@login_required
def api_resolve_did(request, did_value):
    """
    API pour résoudre un DID (authentifié)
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


@csrf_exempt
def public_api_resolve_did(request, did_value):
    """
    API publique pour résoudre un DID (sans authentification)
    Conforme à la spécification W3C DID Resolution
    """
    if request.method != 'GET':
        return JsonResponse({
            "error": "Method not allowed"
        }, status=405)
    
    did_document = DIDManager.resolve_did(did_value)
    
    if did_document:
        return JsonResponse({
            "did": did_value,
            "didDocument": did_document,
            "didResolutionMetadata": {
                "contentType": "application/did+ld+json",
                "updated": timezone.now().isoformat()
            },
            "resolved": True
        }, content_type="application/did+ld+json")
    else:
        return JsonResponse({
            "did": did_value,
            "didResolutionMetadata": {
                "error": "notFound",
                "errorMessage": "DID not found"
            },
            "didDocument": None,
            "resolved": False
        }, status=404, content_type="application/did+ld+json")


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
    Le holder voit exactement ce qui est demandé (creds + attributs)
    """
    try:
        did = request.user.did
        pres_request = PresentationRequest.objects.get(id=request_id, target_holder=did)
        
        # Vérifier que la demande est toujours valide
        if pres_request.status != 'pending':
            messages.warning(request, 'Cette demande n\'est plus en attente')
            return redirect('ssi:presentation_requests')
        
        if pres_request.expires_at < timezone.now():
            pres_request.status = 'expired'
            pres_request.save()
            messages.warning(request, 'Cette demande a expiré')
            return redirect('ssi:presentation_requests')
        
        # Construire les exigences par schéma avec les credentials du holder
        requirements = []
        missing_schemas = []
        
        for schema_id, attrs in (pres_request.schema_requirements or {}).items():
            try:
                schema = Schema.objects.get(id=schema_id)
            except (Schema.DoesNotExist, ValueError, TypeError):
                missing_schemas.append({'schema_id': schema_id, 'attrs': attrs, 'credentials': []})
                continue
            
            schema_credentials = list(
                VerifiableCredential.objects.filter(
                    holder=did,
                    schema=schema,
                    status='active'
                ).order_by('-issued_at')
            )
            
            # Ne garder que les credentials qui possèdent TOUS les attributs demandés
            usable = []
            for cred in schema_credentials:
                claims = cred.get_credential_subject().get('claims', {}) or {}
                if all(a in claims for a in attrs):
                    usable.append(cred)
            
            entry = {
                'schema_id': str(schema_id),
                'schema': schema,
                'attrs': attrs,
                'credentials': usable,
            }
            requirements.append(entry)
            if not usable:
                missing_schemas.append(entry)
        
        # AUTO-SÉLECTION: pour chaque exigence, on marque le credential le plus
        # récent qui couvre déjà tous les attributs demandés. Le rendu HTML cochera
        # alors automatiquement la case correspondante, afin que le holder n'ait
        # plus qu'à cliquer sur « Accepter » (la sélection manuelle n'est plus requise).
        for entry in requirements:
            entry['preselected_credential_id'] = (
                str(entry['credentials'][0].id) if entry['credentials'] else ''
            )

        context = {
            'pres_request': pres_request,
            'requirements': requirements,
            'missing_schemas': missing_schemas,
        }
        return render(request, 'ssi/respond_presentation_request.html', context)
        
    except PresentationRequest.DoesNotExist:
        messages.error(request, 'Demande introuvable')
        return redirect('ssi:presentation_requests')
    except DID.DoesNotExist:
        messages.error(request, 'Vous devez avoir un DID pour répondre aux demandes')
        return redirect('ssi:create_did')


def _auto_select_credentials_by_schema(did, pres_request):
    """
    Pour chaque schéma demandé, renvoie l'ID du credential actif du holder le plus
    récent qui contient TOUS les attributs requis. Retourne {schema_id: cred_id}.
    Sert de filet de sécurité côté serveur: même si le navigateur n'envoie aucun
    credential, la réponse est complétée automatiquement.
    """
    mapping = {}
    for schema_id, attrs in (pres_request.schema_requirements or {}).items():
        try:
            schema = Schema.objects.get(id=schema_id)
        except (Schema.DoesNotExist, ValueError, TypeError):
            continue
        candidates = (
            VerifiableCredential.objects
            .filter(holder=did, schema=schema, status='active')
            .order_by('-issued_at')
        )
        for cred in candidates:
            claims = (cred.get_credential_subject() or {}).get('claims', {}) or {}
            if all(a in claims for a in attrs):
                mapping[str(schema_id)] = str(cred.id)
                break
    return mapping


@login_required
def accept_presentation_request(request, request_id):
    """
    Accepter une demande de présentation et créer la présentation sélective.

    La sélection est robuste: la sélection explicite du holder est respectée, puis
    les schémas demandés non couverts sont complétés automatiquement par le
    meilleur credential disponible. Le holder n'a donc qu'à cliquer « Accepter ».
    """
    if request.method != 'POST':
        return redirect('ssi:presentation_requests')

    wants_htmx = request.headers.get('HX-Request') == 'true'

    def redirect_response(url_name, **kwargs):
        """Redirige en tenant compte d'HTMX (HX-Redirect = navigation complète)."""
        url = reverse(url_name, kwargs=kwargs) if kwargs else reverse(url_name)
        if wants_htmx:
            response = HttpResponse(status=204)
            response['HX-Redirect'] = url
            return response
        return redirect(url_name, **kwargs)

    def error_response(message):
        """Affiche l'erreur en place (HTMX) ou via un toast puis redirige."""
        if wants_htmx:
            return HttpResponse(
                '<div class="alert alert-danger mb-0">'
                '<i class="bi bi-exclamation-triangle me-1"></i>'
                f'{escape(message)}</div>'
            )
        messages.error(request, message)
        return redirect('ssi:respond_presentation_request', request_id=request_id)

    try:
        did = request.user.did
        pres_request = PresentationRequest.objects.get(id=request_id, target_holder=did)

        if pres_request.status != 'pending':
            if wants_htmx:
                return error_response("Cette demande n'est plus en attente")
            messages.warning(request, "Cette demande n'est plus en attente")
            return redirect_response('ssi:presentation_requests')

        if pres_request.expires_at < timezone.now():
            pres_request.status = 'expired'
            pres_request.save()
            if wants_htmx:
                return error_response('Cette demande a expiré')
            messages.warning(request, 'Cette demande a expiré')
            return redirect_response('ssi:presentation_requests')

        # 1) Sélection explicite du holder (peut être vide)
        credential_ids = [
            cid for cid in request.POST.getlist('credentials')
            if cid and str(cid).strip()
        ]
        # Dédoublonne en conservant l'ordre
        credential_ids = list(dict.fromkeys(credential_ids))

        # 2) Schémas déjà couverts par la sélection explicite
        covered_schemas = set()
        if credential_ids:
            try:
                covered_schemas = {
                    str(c.schema_id)
                    for c in VerifiableCredential.objects.filter(
                        id__in=credential_ids, holder=did
                    )
                }
            except (ValidationError, ValueError, TypeError):
                covered_schemas = set()

        # 3) Auto-complétion des schémas demandés non couverts
        auto_by_schema = _auto_select_credentials_by_schema(did, pres_request)
        for schema_id in (pres_request.schema_requirements or {}).keys():
            sid = str(schema_id)
            if sid in covered_schemas:
                continue
            auto_id = auto_by_schema.get(sid)
            if auto_id and auto_id not in credential_ids:
                credential_ids.append(auto_id)
                covered_schemas.add(sid)

        if not credential_ids:
            return error_response(
                "Vous ne possédez pas les credentials requis pour répondre à cette demande. "
                "Vous pouvez la rejeter."
            )

        # Vérifier que le wallet est déverrouillé
        if not request.session.get('wallet_unlocked'):
            # Stocker la demande en attente pour retour après déverrouillage
            request.session['pending_presentation_request_id'] = str(request_id)
            request.session.save()
            if wants_htmx:
                return redirect_response('ssi:unlock_wallet')
            messages.warning(request, 'Vous devez déverrouiller votre wallet avant de répondre à cette demande')
            return redirect_response('ssi:unlock_wallet')

        passphrase = request.session.get('wallet_passphrase')
        if not passphrase:
            if wants_htmx:
                return redirect_response('ssi:unlock_wallet')
            messages.error(request, 'Session wallet expirée')
            return redirect_response('ssi:unlock_wallet')

        # Charger les credentials retenus
        try:
            selected = list(
                VerifiableCredential.objects.filter(id__in=credential_ids, holder=did)
            )
        except (ValidationError, ValueError, TypeError):
            return error_response('Certains credentials sélectionnés sont introuvables')

        if not selected:
            return error_response('Certains credentials sélectionnés sont introuvables')

        # Vérification finale: tous les schémas demandés doivent être couverts
        selected_schema_ids = {str(c.schema.id) for c in selected}
        requested_schema_ids = {str(s) for s in (pres_request.schema_requirements or {}).keys()}
        uncovered = requested_schema_ids - selected_schema_ids
        if uncovered:
            missing_names = []
            for sid in uncovered:
                try:
                    missing_names.append(Schema.objects.get(id=sid).name)
                except (Schema.DoesNotExist, ValueError, TypeError):
                    missing_names.append(sid)
            return error_response(
                'Présentation incomplète: aucun credential valide pour: '
                + ', '.join(missing_names)
            )

        # Construire les attributs à révéler: ceux cochés par le holder (ou tous demandés par défaut)
        attributes_to_reveal = {}
        for credential in selected:
            schema_id = str(credential.schema.id)
            requested_attrs = (pres_request.schema_requirements or {}).get(schema_id, [])
            selected_attrs_raw = (
                request.POST.getlist(f'attrs[{credential.id}][]')
                or request.POST.getlist(f'attrs[{credential.id}]')
            )
            if selected_attrs_raw:
                selected_set = {a for a in selected_attrs_raw if a}
                revealed_attrs = [a for a in requested_attrs if a in selected_set]
            else:
                revealed_attrs = list(requested_attrs)
            if not revealed_attrs:
                return error_response(
                    f'Vous devez révéler au moins un attribut pour '
                    f'{credential.schema.name} (ou décocher ce credential).'
                )
            attributes_to_reveal[str(credential.id)] = revealed_attrs

        # Créer la présentation sélective avec les attributs demandés
        presentation = PresentationManager.create_presentation(
            holder_did=did,
            holder_passphrase=passphrase,
            credential_ids=[str(c.id) for c in selected],
            attributes_to_reveal=attributes_to_reveal,
            verifier_did=pres_request.verifier,
            purpose=pres_request.purpose
        )

        # Lier la présentation à la demande
        pres_request.presentation = presentation
        pres_request.status = 'accepted'
        pres_request.save()

        messages.success(
            request,
            'Présentation créée et envoyée au vérificateur. Il peut maintenant la vérifier.'
        )
        return redirect_response('ssi:presentation_requests')

    except PresentationRequest.DoesNotExist:
        messages.error(request, 'Demande introuvable')
        return redirect_response('ssi:presentation_requests')
    except ValidationError as e:
        return error_response(f'Erreur de validation: {str(e)}')
    except Exception as e:
        return error_response(f'Erreur lors de la création de la présentation: {str(e)}')


@login_required
def reject_presentation_request(request, request_id):
    """
    Rejeter une demande de présentation (confirmation puis POST)
    """
    try:
        did = request.user.did
        pres_request = PresentationRequest.objects.get(id=request_id, target_holder=did)
        
        if request.method == 'POST':
            if pres_request.status != 'pending':
                messages.warning(request, 'Cette demande n\'est plus en attente')
                return redirect('ssi:presentation_requests')
            
            pres_request.status = 'rejected'
            pres_request.save()
            
            # Notifier le verifier
            NotificationService.notify_presentation_request_rejected(pres_request)
            
            messages.success(request, 'Demande rejetée')
            return redirect('ssi:presentation_requests')
        
        # GET: afficher la page de confirmation
        return render(request, 'ssi/reject_presentation_request.html', {
            'pres_request': pres_request
        })
        
    except PresentationRequest.DoesNotExist:
        messages.error(request, 'Demande introuvable')
        return redirect('ssi:presentation_requests')
    except DID.DoesNotExist:
        messages.error(request, 'Vous devez avoir un DID')
        return redirect('ssi:create_did')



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


# ============ FOLDER MANAGEMENT VIEWS ============

@login_required
def create_folder(request):
    """
    Créer un dossier pour organiser les credentials
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    if request.method == 'POST':
        name = request.POST.get('name')
        description = request.POST.get('description', '')
        
        if not name:
            messages.error(request, 'Le nom du dossier est obligatoire')
            return render(request, 'ssi/create_folder.html')
        
        try:
            from apps.ssi.models import CredentialFolder
            folder = CredentialFolder.objects.create(
                holder=did,
                name=name,
                description=description
            )
            messages.success(request, f'Dossier {name} créé')
            return redirect('ssi:wallet')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/create_folder.html')


@login_required
def edit_folder(request, folder_id):
    """
    Modifier un dossier
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        from apps.ssi.models import CredentialFolder
        folder = CredentialFolder.objects.get(id=folder_id, holder=did)
    except CredentialFolder.DoesNotExist:
        messages.error(request, 'Dossier introuvable')
        return redirect('ssi:wallet')
    
    if request.method == 'POST':
        name = request.POST.get('name')
        description = request.POST.get('description', '')
        
        if not name:
            messages.error(request, 'Le nom du dossier est obligatoire')
            return render(request, 'ssi/edit_folder.html', {'folder': folder})
        
        try:
            folder.name = name
            folder.description = description
            folder.save()
            messages.success(request, f'Dossier {name} modifié')
            return redirect('ssi:wallet')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/edit_folder.html', {'folder': folder})


@login_required
def delete_folder(request, folder_id):
    """
    Supprimer un dossier avec confirmation
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        from apps.ssi.models import CredentialFolder
        folder = CredentialFolder.objects.get(id=folder_id, holder=did)
    except CredentialFolder.DoesNotExist:
        messages.error(request, 'Dossier introuvable')
        return redirect('ssi:wallet')
    
    if request.method == 'POST':
        # Les credentials dans ce dossier ne seront plus associés
        folder.credentials.all().update(folder=None)
        folder.delete()
        messages.success(request, f'Dossier {folder.name} supprimé')
        return redirect('ssi:wallet')
    
    return render(request, 'ssi/delete_folder_confirm.html', {'folder': folder})


@login_required
def add_credential_to_folder(request, credential_id, folder_id):
    """
    Ajouter un credential à un dossier
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        from apps.ssi.models import CredentialFolder, VerifiableCredential
        credential = VerifiableCredential.objects.get(id=credential_id, holder=did)
        folder = CredentialFolder.objects.get(id=folder_id, holder=did)
        
        credential.folder = folder
        credential.save()
        messages.success(request, f'Credential ajouté au dossier {folder.name}')
    except CredentialFolder.DoesNotExist:
        messages.error(request, 'Dossier introuvable')
    except VerifiableCredential.DoesNotExist:
        messages.error(request, 'Credential introuvable')
    
    return redirect('ssi:wallet')


@login_required
def remove_credential_from_folder(request, credential_id):
    """
    Retirer un credential de son dossier
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        credential = VerifiableCredential.objects.get(id=credential_id, holder=did)
        credential.folder = None
        credential.save()
        messages.success(request, 'Credential retiré du dossier')
    except VerifiableCredential.DoesNotExist:
        messages.error(request, 'Credential introuvable')
    
    return redirect('ssi:wallet')


# ============ TAG MANAGEMENT VIEWS ============

@login_required
def add_tag_to_credential(request, credential_id):
    """
    Ajouter un tag à un credential
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    if request.method == 'POST':
        tag = request.POST.get('tag')
        
        if not tag:
            messages.error(request, 'Le tag est obligatoire')
            return redirect('ssi:credential_detail', credential_id=credential_id)
        
        try:
            credential = VerifiableCredential.objects.get(id=credential_id, holder=did)
            
            if credential.tags is None:
                credential.tags = []
            
            if tag not in credential.tags:
                credential.tags.append(tag)
                credential.save()
                messages.success(request, f'Tag {tag} ajouté')
            else:
                messages.warning(request, 'Ce tag existe déjà')
        except VerifiableCredential.DoesNotExist:
            messages.error(request, 'Credential introuvable')
    
    return redirect('ssi:credential_detail', credential_id=credential_id)


@login_required
def remove_tag_from_credential(request, credential_id, tag):
    """
    Supprimer un tag d'un credential
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        credential = VerifiableCredential.objects.get(id=credential_id, holder=did)
        
        if credential.tags and tag in credential.tags:
            credential.tags.remove(tag)
            credential.save()
            messages.success(request, f'Tag {tag} supprimé')
        else:
            messages.warning(request, 'Tag introuvable')
    except VerifiableCredential.DoesNotExist:
        messages.error(request, 'Credential introuvable')
    
    return redirect('ssi:credential_detail', credential_id=credential_id)


# ============ CREDENTIAL DELETION VIEW ============

@login_required
def delete_credential(request, credential_id):
    """
    Supprimer un credential avec confirmation
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    try:
        credential = VerifiableCredential.objects.get(id=credential_id, holder=did)
    except VerifiableCredential.DoesNotExist:
        messages.error(request, 'Credential introuvable')
        return redirect('ssi:wallet')
    
    if request.method == 'POST':
        credential_id_str = str(credential.id)
        credential.delete()
        
        AuditLog.log(
            user=request.user,
            action='DELETE_CREDENTIAL',
            details=f'Suppression du credential {credential_id_str}',
            request=request
        )
        
        messages.success(request, 'Credential supprimé')
        return redirect('ssi:wallet')
    
    return render(request, 'ssi/delete_credential_confirm.html', {'credential': credential})


# ============ CREDENTIAL REQUEST VIEWS ============

@login_required
@require_holder
def request_credential(request):
    """
    Demander un credential à un issuer
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    # Vérifier si le wallet est déverrouillé
    if not request.session.get('wallet_unlocked'):
        return redirect('ssi:unlock_wallet')
    
    did = request.user.did
    
    # Récupérer tous les schémas actifs (attributs normalisés pour l'affichage)
    schemas = [
        {
            'id': str(s.id),
            'name': s.name,
            'version': s.version,
            'attributes': schema_attribute_names(s),
        }
        for s in Schema.objects.filter(is_active=True).order_by('name')
    ]
    schema_map = {s['id']: s for s in schemas}
    
    if request.method == 'POST':
        schema_id = request.POST.get('schema')
        issuer_did = request.POST.get('issuer_did', '').strip()
        purpose = request.POST.get('purpose', '')
        
        if not schema_id or not issuer_did:
            messages.error(request, 'Veuillez sélectionner un schéma et un issuer')
            return render(request, 'ssi/request_credential.html', {'schemas': schemas})
        
        try:
            schema = Schema.objects.get(id=schema_id, is_active=True)
            issuer = DID.objects.get(did=issuer_did, is_active=True)
            
            # Créer la demande avec les données du schéma (attributs normalisés)
            attr_names = schema_attribute_names(schema)
            requested_data = {
                attr: (request.POST.get(attr) or '').strip()
                for attr in attr_names
            }
            
            # Validation: tous les attributs obligatoires doivent être renseignés
            missing = [
                a for a in attr_names
                if not requested_data.get(a)
            ]
            if missing:
                messages.error(
                    request,
                    'Veuillez renseigner tous les attributs: ' + ', '.join(missing)
                )
                return render(request, 'ssi/request_credential.html', {'schemas': schemas})
            
            with transaction.atomic():
                credential_request = CredentialRequest.objects.create(
                    holder=did,
                    issuer=issuer,
                    schema=schema,
                    requested_data=requested_data,
                    purpose=purpose,
                    expires_at=timezone.now() + timezone.timedelta(days=30)
                )
                
                # Notifier l'issuer
                NotificationService.notify_credential_requested(credential_request)
            
            AuditLog.log(
                user=request.user,
                action='CREDENTIAL_REQUEST',
                details=f"Demande de credential {schema.name} à {issuer.did[:25]}...",
                request=request
            )
            
            messages.success(request, f'Demande de credential envoyée à {issuer.did[:20]}...')
            return redirect('ssi:my_credential_requests')
            
        except Schema.DoesNotExist:
            messages.error(request, 'Schéma introuvable')
        except DID.DoesNotExist:
            messages.error(request, 'Issuer introuvable')
        except Exception as e:
            messages.error(request, f'Erreur: {str(e)}')
    
    return render(request, 'ssi/request_credential.html', {'schemas': schemas})


@login_required
@require_holder
def my_credential_requests(request):
    """
    Lister les demandes de credentials du holder
    """
    if not hasattr(request.user, 'did'):
        messages.warning(request, 'Vous devez créer un DID d\'abord')
        return redirect('ssi:create_did')
    
    did = request.user.did
    
    from apps.ssi.models import CredentialRequest
    requests = CredentialRequest.objects.filter(holder=did).order_by('-created_at')
    
    return render(request, 'ssi/my_credential_requests.html', {'requests': requests})


@login_required
@require_trust_anchor
@require_issuer
def credential_requests_received(request):
    """
    Lister les demandes de credentials reçues par l'issuer
    """
    did = request.user.did
    
    # Toutes les demandes, avec filtre optionnel par statut
    status_filter = request.GET.get('status', 'pending')
    all_requests = CredentialRequest.objects.filter(issuer=did).order_by('-created_at')
    
    if status_filter in ('pending', 'approved', 'rejected', 'expired'):
        requests = all_requests.filter(status=status_filter)
    else:
        status_filter = 'all'
        requests = all_requests
    
    counts = {
        s: all_requests.filter(status=s).count()
        for s in ('pending', 'approved', 'rejected', 'expired')
    }
    
    return render(request, 'ssi/credential_requests_received.html', {
        'requests': requests,
        'counts': counts,
        'status_filter': status_filter,
    })


@login_required
@require_trust_anchor
@require_issuer
def approve_credential_request(request, request_id):
    """
    Approuver une demande de credential
    Affiche d'abord les détails pour vérification, puis émet le credential
    """
    did = request.user.did
    
    try:
        credential_request = CredentialRequest.objects.select_related(
            'holder', 'issuer', 'schema'
        ).get(id=request_id, issuer=did)
        
        if credential_request.status != 'pending':
            messages.warning(request, 'Cette demande n\'est plus en attente')
            return redirect('ssi:credential_requests_received')
        
        if request.method == 'POST':
            issuer_passphrase = request.POST.get('issuer_passphrase')
            try:
                expires_in_days = int(request.POST.get('expires_in_days', 365))
            except (TypeError, ValueError):
                expires_in_days = 365
            
            if not issuer_passphrase:
                messages.error(request, 'La passphrase est requise')
                return render(request, 'ssi/approve_credential_request.html', {
                    'request_obj': credential_request
                })
            
            try:
                # Vérifier les informations fournies puis émettre le credential
                with transaction.atomic():
                    credential = CredentialManager.issue_credential_from_request(
                        credential_request=credential_request,
                        issuer_passphrase=issuer_passphrase,
                        expires_in_days=expires_in_days
                    )
                    
                    # Mettre à jour la demande
                    credential_request.status = 'approved'
                    credential_request.reviewed_at = timezone.now()
                    credential_request.issued_credential = credential
                    credential_request.save()
                
                messages.success(
                    request,
                    f'Credential émis pour {credential_request.holder.did[:20]}... '
                    f'et holder notifié'
                )
                return redirect('ssi:credential_requests_received')
                
            except ValidationError as e:
                messages.error(request, f'Erreur de validation: {str(e)}')
            except Exception as e:
                messages.error(request, f'Erreur lors de l\'émission: {str(e)}')
        
        # GET request - afficher le formulaire de confirmation
        return render(request, 'ssi/approve_credential_request.html', {
            'request_obj': credential_request
        })
        
    except (CredentialRequest.DoesNotExist, ValueError, TypeError):
        messages.error(request, 'Demande introuvable')
        return redirect('ssi:credential_requests_received')


@login_required
@require_trust_anchor
@require_issuer
def reject_credential_request(request, request_id):
    """
    Rejeter une demande de credential
    """
    did = request.user.did
    
    if request.method == 'POST':
        rejection_reason = request.POST.get('rejection_reason', '')
        
        try:
            credential_request = CredentialRequest.objects.get(id=request_id, issuer=did)
            
            if credential_request.status != 'pending':
                messages.warning(request, 'Cette demande n\'est plus en attente')
                return redirect('ssi:credential_requests_received')
            
            credential_request.status = 'rejected'
            credential_request.rejection_reason = rejection_reason
            credential_request.reviewed_at = timezone.now()
            credential_request.save()
            
            # Notifier le holder de la décision avec la raison
            NotificationService.notify_credential_request_rejected(credential_request)
            
            messages.success(request, 'Demande rejetée, le holder a été notifié')
            return redirect('ssi:credential_requests_received')
            
        except (CredentialRequest.DoesNotExist, ValueError, TypeError):
            messages.error(request, 'Demande introuvable')
            return redirect('ssi:credential_requests_received')
    
    return render(request, 'ssi/reject_credential_request.html', {'request_id': request_id})


@login_required
@require_trust_anchor
@require_verifier
def verify_credential(request):
    """
    Vérification directe d'un credential par le verifier.
    - Par identifiant (credential partagé par le holder via credential_share)
    - Ou par collage du JSON du credential
    Affiche les attributs en clair et le résultat de la vérification.
    """
    credential = None
    result = None
    credential_json_input = ''
    
    if request.method == 'POST':
        credential_id = request.POST.get('credential_id', '').strip()
        credential_json_input = request.POST.get('credential_data', '').strip()
        
        if credential_id:
            # 1. Vérification d'un credential connu en base (partagé par un holder)
            try:
                credential = VerifiableCredential.objects.select_related(
                    'issuer', 'holder', 'schema'
                ).get(id=credential_id)
            except (VerifiableCredential.DoesNotExist, ValueError, TypeError):
                messages.error(request, 'Credential introuvable (identifiant invalide)')
            
            if credential is not None:
                result = CredentialManager.verify_credential(str(credential.id))
                AuditLog.log(
                    user=request.user,
                    action='VERIFY_CREDENTIAL',
                    details=(
                        f"Vérification du credential {credential.id}: "
                        f"{'valide' if result['valid'] else 'invalide - ' + result['reason']}"
                    ),
                    request=request
                )
        
        elif credential_json_input:
            # 2. Vérification d'un credential brut (JSON collé)
            try:
                credential_json = json.loads(credential_json_input)
                result = CredentialManager.verify_credential_data(credential_json)
                AuditLog.log(
                    user=request.user,
                    action='VERIFY_CREDENTIAL',
                    details=(
                        "Vérification d'un credential JSON: "
                        f"{'valide' if result['valid'] else 'invalide - ' + result['reason']}"
                    ),
                    request=request
                )
            except json.JSONDecodeError:
                messages.error(request, 'JSON invalide')
        else:
            messages.error(request, 'Fournissez un identifiant ou le JSON du credential')
        
        if result is not None:
            if result['valid']:
                messages.success(request, result['reason'])
            else:
                messages.error(request, result['reason'])
    
    else:
        # GET: pré-remplir si un credential est partagé via ?credential_id=
        credential_id = request.GET.get('credential_id', '').strip()
        if credential_id:
            try:
                credential = VerifiableCredential.objects.select_related(
                    'issuer', 'holder', 'schema'
                ).get(id=credential_id)
            except (VerifiableCredential.DoesNotExist, ValueError, TypeError):
                messages.error(request, 'Credential introuvable (identifiant invalide)')
                credential = None
    
    return render(request, 'ssi/verify_credential.html', {
        'credential': credential,
        'result': result,
        'credential_json_input': credential_json_input,
    })


@login_required
@require_trust_anchor
@require_verifier
def verification_history(request):
    """
    Historique des vérifications effectuées
    (présentations vérifiées + vérifications directes de credentials)
    """
    try:
        did = request.user.did
        verifications = SelectivePresentation.objects.filter(verifier=did).order_by('-created_at')
    except DID.DoesNotExist:
        verifications = []
    
    # Vérifications directes de credentials (journal d'audit)
    credential_verifications = AuditLog.objects.filter(
        user=request.user,
        action='VERIFY_CREDENTIAL'
    ).order_by('-timestamp')[:50]
    
    return render(request, 'ssi/verification_history.html', {
        'verifications': verifications,
        'credential_verifications': credential_verifications,
    })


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
        try:
            data = json.loads(request.body)
        except json.JSONDecodeError:
            return JsonResponse({"error": "JSON invalide"}, status=400)
        signature = data.get('signature')
        message = data.get('message')
        public_key = data.get('public_key')
        
        if not signature or message is None or not public_key:
            return JsonResponse({"error": "signature, message et public_key requis"}, status=400)
        
        # Vérification de la signature (clé publique, données, signature)
        is_valid = SSICrypto.verify_signature(public_key, {"message": message}, signature)
        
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
        try:
            payload = json.loads(request.body)
        except json.JSONDecodeError:
            return JsonResponse({"valid": False, "error": "JSON invalide"}, status=400)
        
        try:
            # Soit un identifiant de credential, soit le VC brut
            if isinstance(payload, dict) and payload.get('credential_id'):
                result = CredentialManager.verify_credential(payload['credential_id'])
            else:
                credential_data = payload.get('credential', payload) if isinstance(payload, dict) else payload
                result = CredentialManager.verify_credential_data(credential_data)
            return JsonResponse(result)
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
        try:
            payload = json.loads(request.body)
        except json.JSONDecodeError:
            return JsonResponse({"valid": False, "error": "JSON invalide"}, status=400)
        
        try:
            presentation_id = payload.get('presentation_id') if isinstance(payload, dict) else payload
            if not presentation_id:
                return JsonResponse({"valid": False, "error": "presentation_id requis"}, status=400)
            result = PresentationManager.verify_presentation(str(presentation_id))
            return JsonResponse(result)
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
    Partage d'un credential avec un verifier.
    Génère un lien de vérification que le holder envoie au verifier:
    le verifier pourra alors voir le credential (attributs en clair)
    et le vérifier directement.
    """
    try:
        credential = VerifiableCredential.objects.select_related(
            'issuer', 'schema'
        ).get(id=credential_id, holder=request.user.did)
    except (VerifiableCredential.DoesNotExist, ValueError, TypeError):
        messages.error(request, 'Credential introuvable')
        return redirect('ssi:wallet')
    
    verify_path = reverse('ssi:verify_credential')
    share_url = request.build_absolute_uri(f"{verify_path}?credential_id={credential.id}")
    
    if request.method == 'POST':
        AuditLog.log(
            user=request.user,
            action='CREATE_PRESENTATION',
            details=f"Partage du credential {credential.id} (lien de vérification généré)",
            request=request
        )
        messages.success(request, 'Lien de vérification généré, envoyez-le au verifier')
    
    return render(request, 'ssi/credential_share.html', {
        'credential': credential,
        'share_url': share_url,
    })

@login_required
def credential_verify(request, credential_id):
    """
    Vérification d'un credential par son holder (intégrité, signature, statut)
    """
    try:
        credential = VerifiableCredential.objects.get(id=credential_id, holder=request.user.did)
    except (VerifiableCredential.DoesNotExist, ValueError, TypeError):
        messages.error(request, 'Credential introuvable')
        return redirect('ssi:wallet')
    
    result = CredentialManager.verify_credential(str(credential.id))
    
    if request.method == 'POST':
        if result['valid']:
            messages.success(request, result['reason'])
        else:
            messages.error(request, result['reason'])
        return redirect('ssi:credential_detail', credential_id=credential.id)
    
    return render(request, 'ssi/credential_verify.html', {
        'credential': credential,
        'result': result,
    })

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
