"""
Tests de bout en bout (e2e) pour les 3 rôles du système SSI.

Holder   : demande de credential, wallet + dossiers, présentation,
           réponse aux demandes du verifier, consultation des présentations.
Issuer   : schémas, réception/traitement des demandes (approbation avec
           vérification des infos, rejet avec raison), émission directe, révocation.
Verifier : demande de présentation précise (creds + attributs), vérification
           avec affichage en clair, vérification directe d'un credential partagé,
           historiques.

Chaque test exécute de vraies requêtes HTTP via le Client Django (pages + POST),
avec lesMiddlewares RBAC, sessions wallet, et vérifie les effets de bord
(credentials, notifications, journaux d'audit).
"""
import json

from django.test import TestCase, Client
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.ssi.models import (
    DID, Schema, VerifiableCredential, CredentialRequest,
    PresentationRequest, SelectivePresentation, CredentialFolder,
    Notification, AuditLog
)
from apps.ssi.services import DIDManager, SchemaManager, CredentialManager

CustomUser = get_user_model()

HOLDER_PASSPHRASE = 'holder-secret-pass'
ISSUER_PASSPHRASE = 'issuer-secret-pass'
VERIFIER_PASSPHRASE = 'verifier-secret-pass'
LOGIN_PASSWORD = 'testpass123'


class SSIFlowBase(TestCase):
    """Base: 3 utilisateurs avec DIDs réels + un schéma d'exemple"""

    @classmethod
    def setUpTestData(cls):
        cls.holder = CustomUser.objects.create_user(
            username='flow_holder', phone_number='+243111000001',
            password=LOGIN_PASSWORD, user_type='holder', is_active=True
        )
        cls.issuer = CustomUser.objects.create_user(
            username='flow_issuer', phone_number='+243111000002',
            password=LOGIN_PASSWORD, user_type='issuer',
            is_active=True, is_trust_anchor=True
        )
        cls.verifier = CustomUser.objects.create_user(
            username='flow_verifier', phone_number='+243111000003',
            password=LOGIN_PASSWORD, user_type='verifier',
            is_active=True, is_trust_anchor=True
        )
        cls.holder_did = DIDManager.create_did(cls.holder, HOLDER_PASSPHRASE)
        cls.issuer_did = DIDManager.create_did(cls.issuer, ISSUER_PASSPHRASE)
        cls.verifier_did = DIDManager.create_did(cls.verifier, VERIFIER_PASSPHRASE)
        cls.schema = SchemaManager.create_schema(
            cls.issuer_did,
            name='Carte Identité',
            attributes=['full_name', 'date_of_birth', 'place_of_birth'],
            version='1.0'
        )

    # ---- Helpers ----

    def client_for(self, user):
        client = Client()
        logged = client.login(username=user.username, password=LOGIN_PASSWORD)
        self.assertTrue(logged, f"login impossible pour {user.username}")
        return client

    def unlock_wallet(self, client, passphrase=HOLDER_PASSPHRASE):
        response = client.post(reverse('ssi:unlock_wallet'), {'passphrase': passphrase})
        self.assertEqual(response.status_code, 302)
        return response

    def issue_sample_credential(self, **overrides):
        data = {
            'issuer_did': self.issuer_did,
            'issuer_passphrase': ISSUER_PASSPHRASE,
            'holder_did_value': self.holder_did.did,
            'schema_id': str(self.schema.id),
            'credential_data': {
                'full_name': 'Jean Kabeya',
                'date_of_birth': '1990-05-12',
                'place_of_birth': 'Kinshasa',
            },
            'expires_in_days': 365,
        }
        data.update(overrides)
        return CredentialManager.issue_credential(**data)


# ============================================================
# HOLDER
# ============================================================

class HolderCredentialRequestFlowTests(SSIFlowBase):
    """Holder: demande de credential"""

    def test_request_requires_unlocked_wallet(self):
        client = self.client_for(self.holder)
        response = client.post(reverse('ssi:request_credential'), {
            'schema': str(self.schema.id),
            'issuer_did': self.issuer_did.did,
            'full_name': 'Jean Kabeya',
            'date_of_birth': '1990-05-12',
            'place_of_birth': 'Kinshasa',
        })
        # Wallet verrouillé => redirection vers le déverrouillage
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('ssi:unlock_wallet'))
        self.assertEqual(CredentialRequest.objects.count(), 0)

    def test_holder_requests_credential_end_to_end(self):
        client = self.client_for(self.holder)
        self.unlock_wallet(client)

        response = client.post(reverse('ssi:request_credential'), {
            'schema': str(self.schema.id),
            'issuer_did': self.issuer_did.did,
            'purpose': 'Ouverture de compte',
            'full_name': 'Jean Kabeya',
            'date_of_birth': '1990-05-12',
            'place_of_birth': 'Kinshasa',
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('ssi:my_credential_requests'))

        cred_request = CredentialRequest.objects.get()
        self.assertEqual(cred_request.holder, self.holder_did)
        self.assertEqual(cred_request.issuer, self.issuer_did)
        self.assertEqual(cred_request.status, 'pending')
        self.assertEqual(cred_request.requested_data['full_name'], 'Jean Kabeya')

        # L'issuer est notifié de la demande
        self.assertTrue(Notification.objects.filter(
            user=self.issuer, title='Nouvelle Demande de Credential'
        ).exists())

        # Le holder voit sa demande
        page = client.get(reverse('ssi:my_credential_requests'))
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'Carte Identité')
        self.assertContains(page, 'En attente')

        # Journal d'audit
        self.assertTrue(AuditLog.objects.filter(
            user=self.holder, action='CREDENTIAL_REQUEST'
        ).exists())

    def test_request_missing_attribute_rejected(self):
        client = self.client_for(self.holder)
        self.unlock_wallet(client)

        response = client.post(reverse('ssi:request_credential'), {
            'schema': str(self.schema.id),
            'issuer_did': self.issuer_did.did,
            'full_name': 'Jean Kabeya',
            # date_of_birth et place_of_birth manquants
        })
        self.assertEqual(response.status_code, 200)  # ré-affichage du formulaire
        self.assertEqual(CredentialRequest.objects.count(), 0)

    def test_request_unknown_issuer_rejected(self):
        client = self.client_for(self.holder)
        self.unlock_wallet(client)

        response = client.post(reverse('ssi:request_credential'), {
            'schema': str(self.schema.id),
            'issuer_did': 'did:ssi:base58:zinconnu',
            'full_name': 'X', 'date_of_birth': 'Y', 'place_of_birth': 'Z',
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(CredentialRequest.objects.count(), 0)

    def test_holder_cannot_access_issuer_pages(self):
        client = self.client_for(self.holder)
        response = client.get(reverse('ssi:issuer_dashboard'))
        # RBAC middleware: redirection vers l'accueil
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('home'))


class HolderWalletFolderTests(SSIFlowBase):
    """Holder: organisation du wallet par dossiers"""

    def setUp(self):
        self.client = self.client_for(self.holder)
        self.unlock_wallet(self.client)
        self.credential = self.issue_sample_credential()

    def test_wallet_lists_credentials(self):
        response = self.client.get(reverse('ssi:wallet'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Carte Identité')

    def test_create_folder_and_assign_credential(self):
        response = self.client.post(reverse('ssi:create_folder'), {
            'name': 'Identité',
            'description': 'Mes documents d\'identité',
        })
        self.assertEqual(response.status_code, 302)

        folder = CredentialFolder.objects.get(name='Identité')
        self.assertEqual(folder.holder, self.holder_did)

        response = self.client.get(
            reverse('ssi:add_credential_to_folder', kwargs={
                'credential_id': self.credential.id, 'folder_id': folder.id
            })
        )
        self.assertEqual(response.status_code, 302)
        self.credential.refresh_from_db()
        self.assertEqual(self.credential.folder, folder)

    def test_wallet_filter_by_folder(self):
        folder = CredentialFolder.objects.create(holder=self.holder_did, name='Identité')
        other = self.issue_sample_credential(
            credential_data={
                'full_name': 'Autre', 'date_of_birth': '2000-01-01',
                'place_of_birth': 'Lubumbashi'
            }
        )
        other.folder = folder
        other.save()

        # Filtre sur le dossier
        response = self.client.get(reverse('ssi:wallet'), {'folder': str(folder.id)})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Autre')
        self.assertNotContains(response, 'Jean Kabeya')

        # Filtre "sans dossier"
        response = self.client.get(reverse('ssi:wallet'), {'folder': 'none'})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Jean Kabeya')
        self.assertNotContains(response, 'Autre')

        # Tous
        response = self.client.get(reverse('ssi:wallet'))
        self.assertContains(response, 'Jean Kabeya')
        self.assertContains(response, 'Autre')

    def test_wallet_unknown_folder_redirects(self):
        response = self.client.get(reverse('ssi:wallet'), {'folder': 'ffffffff-ffff-ffff-ffff-ffffffffffff'})
        self.assertEqual(response.status_code, 302)

    def test_credential_detail_shows_clear_values(self):
        response = self.client.get(
            reverse('ssi:credential_detail', kwargs={'credential_id': self.credential.id})
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Jean Kabeya')          # valeur en clair
        self.assertContains(response, 'Kinshasa')
        # Les détails techniques sont disponibles mais en repli
        self.assertContains(response, 'Détails cryptographiques')

    def test_credential_share_generates_verification_link(self):
        response = self.client.get(
            reverse('ssi:credential_share', kwargs={'credential_id': self.credential.id})
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, str(self.credential.id))
        self.assertContains(response, reverse('ssi:verify_credential'))


class HolderPresentationTests(SSIFlowBase):
    """Holder: présentation directe d'un credential (sélective ou entière)"""

    def setUp(self):
        self.client = self.client_for(self.holder)
        self.unlock_wallet(self.client)
        self.credential = self.issue_sample_credential()

    def test_selective_presentation_via_view(self):
        response = self.client.post(reverse('ssi:present_credential'), {
            'credentials': [str(self.credential.id)],
            f'attrs_{self.credential.id}': ['full_name'],  # divulgation sélective
            'verifier_did': self.verifier_did.did,
            'purpose': 'Vérification KYC',
        })
        self.assertEqual(response.status_code, 302)

        presentation = SelectivePresentation.objects.get()
        revealed = presentation.presentation_data['revealed_claims'][str(self.credential.id)]
        self.assertEqual(list(revealed.keys()), ['full_name'])
        self.assertEqual(revealed['full_name']['value'], 'Jean Kabeya')
        self.assertEqual(presentation.verifier, self.verifier_did)

        # Le verifier est notifié de la réception
        self.assertTrue(Notification.objects.filter(
            user=self.verifier, title='Présentation Reçue'
        ).exists())

        # Détail de la présentation: attributs en clair
        detail = self.client.get(
            reverse('ssi:presentation_detail', kwargs={'presentation_id': presentation.id})
        )
        self.assertEqual(detail.status_code, 200)
        self.assertContains(detail, 'Jean Kabeya')

        # Liste des présentations du holder
        listing = self.client.get(reverse('ssi:my_presentations'))
        self.assertEqual(listing.status_code, 200)
        self.assertContains(listing, 'Vérification KYC')

    def test_full_presentation_when_no_attribute_selected(self):
        response = self.client.post(reverse('ssi:present_credential'), {
            'credentials': [str(self.credential.id)],
            # aucun attribut coché => divulgation entière
            'verifier_did': self.verifier_did.did,
            'purpose': 'Dossier complet',
        })
        self.assertEqual(response.status_code, 302)

        presentation = SelectivePresentation.objects.get()
        revealed = presentation.presentation_data['revealed_claims'][str(self.credential.id)]
        self.assertEqual(
            set(revealed.keys()),
            {'full_name', 'date_of_birth', 'place_of_birth'}
        )

    def test_present_without_wallet_fails(self):
        fresh = self.client_for(self.holder)  # pas de déverrouillage
        response = fresh.post(reverse('ssi:present_credential'), {
            'credentials': [str(self.credential.id)],
            'verifier_did': self.verifier_did.did,
            'purpose': 'essai',
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('ssi:unlock_wallet'))
        self.assertEqual(SelectivePresentation.objects.count(), 0)


# ============================================================
# ISSUER
# ============================================================

class IssuerRequestProcessingTests(SSIFlowBase):
    """Issuer: traitement complet des demandes reçues"""

    def _create_request(self, **overrides):
        from django.utils import timezone
        from datetime import timedelta
        defaults = dict(
            holder=self.holder_did,
            issuer=self.issuer_did,
            schema=self.schema,
            requested_data={
                'full_name': 'Jean Kabeya',
                'date_of_birth': '1990-05-12',
                'place_of_birth': 'Kinshasa',
            },
            purpose='Ouverture de compte',
            expires_at=timezone.now() + timedelta(days=30),
        )
        defaults.update(overrides)
        return CredentialRequest.objects.create(**defaults)

    def test_issuer_sees_received_requests(self):
        cred_request = self._create_request()
        client = self.client_for(self.issuer)

        response = client.get(reverse('ssi:credential_requests_received'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Carte Identité')
        self.assertContains(response, 'Jean Kabeya')

        # Filtre: approuvées (vide au départ)
        response = client.get(reverse('ssi:credential_requests_received') + '?status=approved')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['requests'].count(), 0)

    def test_approve_page_shows_holder_data_in_clear(self):
        cred_request = self._create_request()
        client = self.client_for(self.issuer)

        response = client.get(
            reverse('ssi:approve_credential_request', kwargs={'request_id': cred_request.id})
        )
        self.assertEqual(response.status_code, 200)
        # L'issuer doit pouvoir VÉRIFIER les infos avant d'approuver
        self.assertContains(response, 'Jean Kabeya')
        self.assertContains(response, '1990-05-12')
        self.assertContains(response, 'Kinshasa')
        self.assertContains(response, 'Ouverture de compte')

    def test_approve_issues_credential_and_notifies_holder(self):
        cred_request = self._create_request()
        client = self.client_for(self.issuer)

        response = client.post(
            reverse('ssi:approve_credential_request', kwargs={'request_id': cred_request.id}),
            {'issuer_passphrase': ISSUER_PASSPHRASE, 'expires_in_days': 365}
        )
        self.assertEqual(response.status_code, 302)

        cred_request.refresh_from_db()
        self.assertEqual(cred_request.status, 'approved')
        self.assertIsNotNone(cred_request.issued_credential)
        self.assertIsNotNone(cred_request.reviewed_at)

        credential = cred_request.issued_credential
        self.assertEqual(credential.holder, self.holder_did)
        self.assertEqual(credential.issuer, self.issuer_did)
        claims = credential.get_credential_subject()['claims']
        self.assertEqual(claims['full_name']['value'], 'Jean Kabeya')
        self.assertEqual(claims['place_of_birth']['value'], 'Kinshasa')

        # Le holder est notifié avec un lien vers son credential
        notification = Notification.objects.get(
            user=self.holder, title='Nouveau Credential Reçu'
        )
        self.assertEqual(notification.related_credential, credential)

        # Journal d'audit ISSUE_VC
        self.assertTrue(AuditLog.objects.filter(
            user=self.issuer, action='ISSUE_VC'
        ).exists())

        # Le credential apparaît dans le wallet du holder
        holder_client = self.client_for(self.holder)
        self.unlock_wallet(holder_client)
        wallet = holder_client.get(reverse('ssi:wallet'))
        self.assertContains(wallet, 'Carte Identité')

    def test_approve_with_wrong_passphrase_fails_cleanly(self):
        cred_request = self._create_request()
        client = self.client_for(self.issuer)

        response = client.post(
            reverse('ssi:approve_credential_request', kwargs={'request_id': cred_request.id}),
            {'issuer_passphrase': 'mauvaise-passphrase', 'expires_in_days': 365}
        )
        self.assertEqual(response.status_code, 200)  # ré-affichage avec erreur
        cred_request.refresh_from_db()
        self.assertEqual(cred_request.status, 'pending')
        self.assertEqual(VerifiableCredential.objects.count(), 0)

    def test_reject_notifies_holder_with_reason(self):
        cred_request = self._create_request()
        client = self.client_for(self.issuer)

        # GET: page de confirmation
        page = client.get(
            reverse('ssi:reject_credential_request', kwargs={'request_id': cred_request.id})
        )
        self.assertEqual(page.status_code, 200)

        response = client.post(
            reverse('ssi:reject_credential_request', kwargs={'request_id': cred_request.id}),
            {'rejection_reason': 'Justificatif de revenu manquant'}
        )
        self.assertEqual(response.status_code, 302)

        cred_request.refresh_from_db()
        self.assertEqual(cred_request.status, 'rejected')
        self.assertEqual(cred_request.rejection_reason, 'Justificatif de revenu manquant')

        # Notification du holder contenant la raison
        notification = Notification.objects.get(
            user=self.holder, title='Demande de Credential Rejetée'
        )
        self.assertIn('Justificatif de revenu manquant', notification.message)

    def test_cannot_approve_twice(self):
        cred_request = self._create_request(status='approved')
        client = self.client_for(self.issuer)
        response = client.get(
            reverse('ssi:approve_credential_request', kwargs={'request_id': cred_request.id})
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('ssi:credential_requests_received'))


class IssuerDirectIssueTests(SSIFlowBase):
    """Issuer: émission directe d'un credential + révocation"""

    def _issue_post(self, client, **extra):
        payload = {
            'schema': str(self.schema.id),
            'holder_did': self.holder_did.did,
            'expires_in_days': '365',
            'issuer_passphrase': ISSUER_PASSPHRASE,
            'attr_full_name': 'Jean Kabeya',
            'attr_date_of_birth': '1990-05-12',
            'attr_place_of_birth': 'Kinshasa',
        }
        payload.update(extra)
        return client.post(reverse('ssi:issue_credential'), payload)

    def test_issue_credential_direct(self):
        client = self.client_for(self.issuer)
        response = self._issue_post(client)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('ssi:issued_credentials'))

        credential = VerifiableCredential.objects.get()
        self.assertEqual(credential.holder, self.holder_did)
        claims = credential.get_credential_subject()['claims']
        self.assertEqual(claims['full_name']['value'], 'Jean Kabeya')

        # Holder notifié
        self.assertTrue(Notification.objects.filter(
            user=self.holder, related_credential=credential
        ).exists())

        # Page des credentials émis
        listing = client.get(reverse('ssi:issued_credentials'))
        self.assertEqual(listing.status_code, 200)
        self.assertContains(listing, 'Carte Identité')

    def test_issue_missing_attribute_shows_error(self):
        client = self.client_for(self.issuer)
        response = self._issue_post(client, attr_place_of_birth='')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(VerifiableCredential.objects.count(), 0)

    def test_issue_wrong_passphrase_shows_error(self):
        client = self.client_for(self.issuer)
        response = self._issue_post(client, issuer_passphrase='non')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(VerifiableCredential.objects.count(), 0)

    def test_issue_requires_trust_anchor(self):
        self.issuer.is_trust_anchor = False
        self.issuer.save()
        client = self.client_for(self.issuer)
        response = client.get(reverse('ssi:issue_credential'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('home'))

    def test_revoke_credential_notifies_holder(self):
        credential = self.issue_sample_credential()
        client = self.client_for(self.issuer)

        response = client.post(
            reverse('ssi:revoke_credential', kwargs={'credential_id': credential.id}),
            {'reason': 'Document falsifié', 'issuer_passphrase': ISSUER_PASSPHRASE}
        )
        self.assertEqual(response.status_code, 302)

        credential.refresh_from_db()
        self.assertEqual(credential.status, 'revoked')

        # Vérification: le credential n'est plus valide
        result = CredentialManager.verify_credential(str(credential.id))
        self.assertFalse(result['valid'])

        # Holder notifié de la révocation
        self.assertTrue(Notification.objects.filter(
            user=self.holder, notification_type='revocation'
        ).exists())

    def test_issuer_cannot_revoke_foreign_credential(self):
        # Credential émis par un autre issuer
        other_issuer_user = CustomUser.objects.create_user(
            username='other_issuer', phone_number='+243111000009',
            password=LOGIN_PASSWORD, user_type='issuer',
            is_active=True, is_trust_anchor=True
        )
        other_issuer_did = DIDManager.create_did(other_issuer_user, 'other-issuer-pass')
        other_schema = SchemaManager.create_schema(
            other_issuer_did, 'Autre', ['full_name'], '1.0'
        )
        foreign = CredentialManager.issue_credential(
            issuer_did=other_issuer_did,
            issuer_passphrase='other-issuer-pass',
            holder_did_value=self.holder_did.did,
            schema_id=str(other_schema.id),
            credential_data={'full_name': 'X'},
            expires_in_days=30,
        )
        client = self.client_for(self.issuer)
        response = client.post(
            reverse('ssi:revoke_credential', kwargs={'credential_id': foreign.id}),
            {'reason': 'essai', 'issuer_passphrase': ISSUER_PASSPHRASE}
        )
        # Credential introuvable pour cet issuer => redirection avec erreur
        self.assertEqual(response.status_code, 302)
        foreign.refresh_from_db()
        self.assertEqual(foreign.status, 'active')


# ============================================================
# VERIFIER
# ============================================================

class VerifierPresentationRequestTests(SSIFlowBase):
    """Verifier: demande précise (creds + attributs) et réponse du holder"""

    def _verifier_request(self, client, **extra):
        payload = {
            'holder_did': self.holder_did.did,
            'purpose': 'Vérification pour crédit',
            'expires_in_hours': '24',
            f'schema_{self.schema.id}': 'on',
            f'attrs_{self.schema.id}': ['full_name', 'date_of_birth'],
        }
        payload.update(extra)
        return client.post(reverse('ssi:request_presentation'), payload)

    def test_verifier_creates_precise_request(self):
        client = self.client_for(self.verifier)
        response = self._verifier_request(client)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('ssi:verifier_dashboard'))

        pres_request = PresentationRequest.objects.get()
        self.assertEqual(pres_request.verifier, self.verifier_did)
        self.assertEqual(pres_request.target_holder, self.holder_did)
        self.assertEqual(
            pres_request.schema_requirements[str(self.schema.id)],
            ['full_name', 'date_of_birth']
        )

        # Holder notifié
        self.assertTrue(Notification.objects.filter(
            user=self.holder, title='Demande de Présentation'
        ).exists())

    def test_request_without_attributes_rejected(self):
        client = self.client_for(self.verifier)
        response = self._verifier_request(client, **{f'attrs_{self.schema.id}': []})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(PresentationRequest.objects.count(), 0)

    def test_request_with_invalid_attribute_rejected(self):
        client = self.client_for(self.verifier)
        response = self._verifier_request(
            client, **{f'attrs_{self.schema.id}': ['full_name', 'attribut_fantome']}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(PresentationRequest.objects.count(), 0)

    def test_request_unknown_holder_rejected(self):
        client = self.client_for(self.verifier)
        response = self._verifier_request(client, holder_did='did:ssi:base58:zinconnu')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(PresentationRequest.objects.count(), 0)

    def test_holder_sees_and_responds_to_request(self):
        # Le verifier crée la demande
        verifier_client = self.client_for(self.verifier)
        self._verifier_request(verifier_client)

        # Le holder voit la demande
        holder_client = self.client_for(self.holder)
        listing = holder_client.get(reverse('ssi:presentation_requests'))
        self.assertEqual(listing.status_code, 200)
        self.assertContains(listing, 'Vérification pour crédit')

        # Page de réponse: exigences affichées
        pres_request = PresentationRequest.objects.get()
        respond = holder_client.get(
            reverse('ssi:respond_presentation_request', kwargs={'request_id': pres_request.id})
        )
        self.assertEqual(respond.status_code, 200)
        self.assertContains(respond, 'full_name')
        self.assertContains(respond, 'date_of_birth')

        # Le holder accepte en présentant tout ce qui est demandé, en une fois
        credential = self.issue_sample_credential()
        self.unlock_wallet(holder_client)
        response = holder_client.post(
            reverse('ssi:accept_presentation_request', kwargs={'request_id': pres_request.id}),
            {'credentials': [str(credential.id)]}
        )
        self.assertEqual(response.status_code, 302)

        pres_request.refresh_from_db()
        self.assertEqual(pres_request.status, 'accepted')

        presentation = pres_request.presentation
        revealed = presentation.presentation_data['revealed_claims'][str(credential.id)]
        self.assertEqual(set(revealed.keys()), {'full_name', 'date_of_birth'})
        # Divulgation sélective: place_of_birth PAS révélé
        self.assertNotIn('place_of_birth', revealed)
        self.assertEqual(revealed['full_name']['value'], 'Jean Kabeya')

        # Le verifier est notifié de la réception
        self.assertTrue(Notification.objects.filter(
            user=self.verifier, title='Présentation Reçue'
        ).exists())

    def test_holder_must_cover_all_requested_schemas(self):
        verifier_client = self.client_for(self.verifier)
        self._verifier_request(verifier_client)
        pres_request = PresentationRequest.objects.get()

        holder_client = self.client_for(self.holder)
        self.unlock_wallet(holder_client)

        # Aucun credential sélectionné => erreur, rien n'est créé
        response = holder_client.post(
            reverse('ssi:accept_presentation_request', kwargs={'request_id': pres_request.id}),
            {}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(SelectivePresentation.objects.count(), 0)
        pres_request.refresh_from_db()
        self.assertEqual(pres_request.status, 'pending')

    def test_holder_rejects_request_and_verifier_is_notified(self):
        verifier_client = self.client_for(self.verifier)
        self._verifier_request(verifier_client)
        pres_request = PresentationRequest.objects.get()

        holder_client = self.client_for(self.holder)

        # GET: confirmation
        confirm = holder_client.get(
            reverse('ssi:reject_presentation_request', kwargs={'request_id': pres_request.id})
        )
        self.assertEqual(confirm.status_code, 200)

        # POST: rejet
        response = holder_client.post(
            reverse('ssi:reject_presentation_request', kwargs={'request_id': pres_request.id})
        )
        self.assertEqual(response.status_code, 302)
        pres_request.refresh_from_db()
        self.assertEqual(pres_request.status, 'rejected')

        self.assertTrue(Notification.objects.filter(
            user=self.verifier, title='Demande de Présentation Rejetée'
        ).exists())

    def test_holder_cannot_respond_to_foreign_request(self):
        verifier_client = self.client_for(self.verifier)
        self._verifier_request(verifier_client)
        pres_request = PresentationRequest.objects.get()

        # Un autre holder n'a pas accès à cette demande
        other_holder = CustomUser.objects.create_user(
            username='other_holder', phone_number='+243111000010',
            password=LOGIN_PASSWORD, user_type='holder', is_active=True
        )
        DIDManager.create_did(other_holder, 'other-holder-pass')
        other_client = self.client_for(other_holder)
        response = other_client.get(
            reverse('ssi:respond_presentation_request', kwargs={'request_id': pres_request.id})
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('ssi:presentation_requests'))


class VerifierVerificationTests(SSIFlowBase):
    """Verifier: vérification d'une présentation avec attributs en clair"""

    def _make_presentation(self, attrs=None):
        credential = self.issue_sample_credential()
        from apps.ssi.services import PresentationManager
        return PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase=HOLDER_PASSPHRASE,
            credential_ids=[str(credential.id)],
            attributes_to_reveal={str(credential.id): attrs or ['full_name']},
            verifier_did=self.verifier_did,
            purpose='Vérification KYC'
        )

    def test_verifier_sees_revealed_attributes_in_clear(self):
        presentation = self._make_presentation(['full_name', 'date_of_birth'])
        client = self.client_for(self.verifier)

        response = client.get(
            reverse('ssi:verify_presentation', kwargs={'presentation_id': presentation.id})
        )
        self.assertEqual(response.status_code, 200)
        # Attributs révélés visibles en clair
        self.assertContains(response, 'Jean Kabeya')
        self.assertContains(response, '1990-05-12')
        # Attribut NON révélé absent de la section attributs de la présentation
        # (le footer du site peut contenir 'Kinshasa' comme ville du siège)
        self.assertContains(response, 'full_name')
        self.assertContains(response, 'date_of_birth')
        self.assertNotContains(response, 'place_of_birth')

    def test_verify_presentation_success(self):
        presentation = self._make_presentation(['full_name'])
        client = self.client_for(self.verifier)

        response = client.post(
            reverse('ssi:verify_presentation', kwargs={'presentation_id': presentation.id})
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,
            reverse('ssi:verification_result', kwargs={'presentation_id': presentation.id})
        )

        presentation.refresh_from_db()
        self.assertTrue(presentation.verified)
        self.assertIsNotNone(presentation.verified_at)

        # Résultat consultable
        result_page = client.get(
            reverse('ssi:verification_result', kwargs={'presentation_id': presentation.id})
        )
        self.assertEqual(result_page.status_code, 200)
        self.assertContains(result_page, 'Présentation Valide')

        # Holder notifié du résultat
        self.assertTrue(Notification.objects.filter(
            user=self.holder, title='Présentation Vérifiée'
        ).exists())

        # Audit
        self.assertTrue(AuditLog.objects.filter(
            user=self.verifier, action='VERIFY_PRESENTATION'
        ).exists())

    def test_verify_tampered_presentation_fails(self):
        presentation = self._make_presentation(['full_name'])
        # Altération après coup: changer la valeur révélée
        presentation.presentation_data['revealed_claims'][str(
            presentation.credentials.first().id
        )]['full_name']['value'] = 'Imposteur'
        presentation.save()

        client = self.client_for(self.verifier)
        response = client.post(
            reverse('ssi:verify_presentation', kwargs={'presentation_id': presentation.id})
        )
        self.assertEqual(response.status_code, 302)

        presentation.refresh_from_db()
        self.assertFalse(presentation.verified)
        # La vérification doit identifier l'attribut falsifié
        reason = presentation.verification_details['reason']
        self.assertTrue('full_name' in reason or 'falsifié' in reason.lower())

    def test_verification_history_shows_presentations_and_credentials(self):
        presentation = self._make_presentation(['full_name'])
        verifier_client = self.client_for(self.verifier)
        verifier_client.post(
            reverse('ssi:verify_presentation', kwargs={'presentation_id': presentation.id})
        )

        # Vérification directe d'un credential
        credential = self.issue_sample_credential(
            credential_data={
                'full_name': 'Second', 'date_of_birth': '1991-01-01',
                'place_of_birth': 'Matadi'
            }
        )
        verifier_client.post(reverse('ssi:verify_credential'), {
            'credential_id': str(credential.id)
        })

        history = verifier_client.get(reverse('ssi:verification_history'))
        self.assertEqual(history.status_code, 200)
        self.assertContains(history, 'Vérification KYC')       # présentation
        self.assertContains(history, 'valide')                 # vérification directe (audit)
        self.assertTrue(AuditLog.objects.filter(
            user=self.verifier, action='VERIFY_CREDENTIAL'
        ).exists())

    def test_verifier_cannot_see_other_verifier_presentation(self):
        presentation = self._make_presentation(['full_name'])
        other_verifier = CustomUser.objects.create_user(
            username='other_verifier', phone_number='+243111000011',
            password=LOGIN_PASSWORD, user_type='verifier',
            is_active=True, is_trust_anchor=True
        )
        DIDManager.create_did(other_verifier, 'other-verifier-pass')
        other_client = self.client_for(other_verifier)

        response = other_client.get(
            reverse('ssi:verify_presentation', kwargs={'presentation_id': presentation.id})
        )
        self.assertEqual(response.status_code, 302)  # redirection: pas sa présentation

    def test_holder_cannot_access_verifier_pages(self):
        client = self.client_for(self.holder)
        response = client.get(reverse('ssi:verify_credential'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('home'))


class VerifierDirectCredentialTests(SSIFlowBase):
    """Verifier: voir et vérifier directement un credential partagé par un holder"""

    def setUp(self):
        self.credential = self.issue_sample_credential()
        self.client = self.client_for(self.verifier)

    def test_verifier_sees_shared_credential_by_id(self):
        response = self.client.get(
            reverse('ssi:verify_credential'),
            {'credential_id': str(self.credential.id)}
        )
        self.assertEqual(response.status_code, 200)
        # Attributs en clair
        self.assertContains(response, 'Jean Kabeya')
        self.assertContains(response, '1990-05-12')
        self.assertContains(response, 'Kinshasa')

    def test_verify_by_credential_id_succeeds(self):
        response = self.client.post(reverse('ssi:verify_credential'), {
            'credential_id': str(self.credential.id)
        })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context['result']['valid'])

        self.assertTrue(AuditLog.objects.filter(
            user=self.verifier, action='VERIFY_CREDENTIAL'
        ).exists())

    def test_verify_unknown_id_shows_error(self):
        response = self.client.post(reverse('ssi:verify_credential'), {
            'credential_id': 'ffffffff-ffff-ffff-ffff-ffffffffffff'
        })
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.context['result'])

    def test_verify_pasted_json_succeeds(self):
        response = self.client.post(reverse('ssi:verify_credential'), {
            'credential_data': json.dumps(self.credential.credential_data)
        })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context['result']['valid'])

    def test_verify_tampered_json_fails(self):
        import copy
        data = copy.deepcopy(self.credential.credential_data)
        data['credentialSubject']['claims']['full_name']['value'] = 'Pirate'
        response = self.client.post(reverse('ssi:verify_credential'), {
            'credential_data': json.dumps(data)
        })
        self.assertEqual(response.status_code, 200)
        result = response.context['result']
        self.assertFalse(result['valid'])

    def test_verify_invalid_json_shows_error(self):
        response = self.client.post(reverse('ssi:verify_credential'), {
            'credential_data': 'ceci n\'est pas du json'
        })
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.context['result'])

    def test_verify_empty_post_shows_error(self):
        response = self.client.post(reverse('ssi:verify_credential'), {})
        self.assertEqual(response.status_code, 200)

    def test_api_verify_credential_endpoint(self):
        response = self.client.post(
            reverse('ssi:api_verify_credential'),
            data=json.dumps({'credential_id': str(self.credential.id)}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['valid'])

        # Version VC brut
        response = self.client.post(
            reverse('ssi:api_verify_credential'),
            data=json.dumps({'credential': self.credential.credential_data}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['valid'])

    def test_api_verify_presentation_endpoint(self):
        from apps.ssi.services import PresentationManager
        presentation = PresentationManager.create_presentation(
            holder_did=self.holder_did,
            holder_passphrase=HOLDER_PASSPHRASE,
            credential_ids=[str(self.credential.id)],
            attributes_to_reveal={str(self.credential.id): ['full_name']},
            verifier_did=self.verifier_did,
            purpose='API'
        )
        response = self.client.post(
            reverse('ssi:api_verify_presentation'),
            data=json.dumps({'presentation_id': str(presentation.id)}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['valid'])


# ============================================================
# INTÉGRATION: cycle complet les 3 rôles
# ============================================================

class FullLifecycleIntegrationTests(SSIFlowBase):
    """Parcours complet: demande -> approbation -> wallet -> présentation -> vérification"""

    def test_full_lifecycle(self):
        # 1. Holder: demande un credential
        holder_client = self.client_for(self.holder)
        self.unlock_wallet(holder_client)
        holder_client.post(reverse('ssi:request_credential'), {
            'schema': str(self.schema.id),
            'issuer_did': self.issuer_did.did,
            'purpose': 'Dossier de crédit',
            'full_name': 'Jean Kabeya',
            'date_of_birth': '1990-05-12',
            'place_of_birth': 'Kinshasa',
        })
        cred_request = CredentialRequest.objects.get()
        self.assertEqual(cred_request.status, 'pending')

        # 2. Issuer: examine et approuve
        issuer_client = self.client_for(self.issuer)
        approve_page = issuer_client.get(
            reverse('ssi:approve_credential_request', kwargs={'request_id': cred_request.id})
        )
        self.assertContains(approve_page, 'Jean Kabeya')

        issuer_client.post(
            reverse('ssi:approve_credential_request', kwargs={'request_id': cred_request.id}),
            {'issuer_passphrase': ISSUER_PASSPHRASE, 'expires_in_days': '365'}
        )
        cred_request.refresh_from_db()
        self.assertEqual(cred_request.status, 'approved')
        credential = cred_request.issued_credential
        self.assertIsNotNone(credential)

        # 3. Holder: le credential est dans son wallet, il le range dans un dossier
        holder_client.post(reverse('ssi:create_folder'), {'name': 'Crédit'})
        folder = CredentialFolder.objects.get(name='Crédit')
        holder_client.get(reverse('ssi:add_credential_to_folder', kwargs={
            'credential_id': credential.id, 'folder_id': folder.id
        }))
        wallet = holder_client.get(reverse('ssi:wallet'), {'folder': str(folder.id)})
        self.assertContains(wallet, 'Carte Identité')

        # 4. Verifier: demande une présentation précise
        verifier_client = self.client_for(self.verifier)
        verifier_client.post(reverse('ssi:request_presentation'), {
            'holder_did': self.holder_did.did,
            'purpose': 'Vérification crédit',
            'expires_in_hours': '24',
            f'schema_{self.schema.id}': 'on',
            f'attrs_{self.schema.id}': ['full_name', 'place_of_birth'],
        })
        pres_request = PresentationRequest.objects.get()

        # 5. Holder: présente tout ce qui est demandé en une fois
        respond = holder_client.get(
            reverse('ssi:respond_presentation_request', kwargs={'request_id': pres_request.id})
        )
        self.assertContains(respond, 'full_name')
        self.assertContains(respond, 'place_of_birth')

        holder_client.post(
            reverse('ssi:accept_presentation_request', kwargs={'request_id': pres_request.id}),
            {'credentials': [str(credential.id)]}
        )
        pres_request.refresh_from_db()
        self.assertEqual(pres_request.status, 'accepted')
        presentation = pres_request.presentation

        revealed = presentation.presentation_data['revealed_claims'][str(credential.id)]
        self.assertEqual(set(revealed.keys()), {'full_name', 'place_of_birth'})
        self.assertNotIn('date_of_birth', revealed)  # divulgation sélective

        # 6. Verifier: consulte (en clair) puis vérifie
        verify_page = verifier_client.get(
            reverse('ssi:verify_presentation', kwargs={'presentation_id': presentation.id})
        )
        self.assertContains(verify_page, 'Jean Kabeya')
        self.assertContains(verify_page, 'Kinshasa')
        self.assertNotContains(verify_page, '1990-05-12')  # non révélé

        verifier_client.post(
            reverse('ssi:verify_presentation', kwargs={'presentation_id': presentation.id})
        )
        presentation.refresh_from_db()
        self.assertTrue(presentation.verified)

        # 7. Historiques des deux côtés
        history = verifier_client.get(reverse('ssi:verification_history'))
        self.assertContains(history, 'Vérification crédit')
        presentations = holder_client.get(reverse('ssi:my_presentations'))
        self.assertContains(presentations, 'Vérification crédit')

        # 8. Issuer: peut révoquer; le credential devient invalide
        issuer_client.post(
            reverse('ssi:revoke_credential', kwargs={'credential_id': credential.id}),
            {'reason': 'Fraude détectée', 'issuer_passphrase': ISSUER_PASSPHRASE}
        )
        self.assertFalse(CredentialManager.verify_credential(str(credential.id))['valid'])

        # 9. Notifications cohérentes pour chaque rôle
        self.assertTrue(Notification.objects.filter(
            user=self.issuer, title='Nouvelle Demande de Credential'
        ).exists())
        self.assertTrue(Notification.objects.filter(
            user=self.holder, title='Nouveau Credential Reçu'
        ).exists())
        self.assertTrue(Notification.objects.filter(
            user=self.holder, title='Demande de Présentation'
        ).exists())
        self.assertTrue(Notification.objects.filter(
            user=self.verifier, title='Présentation Reçue'
        ).exists())
        self.assertTrue(Notification.objects.filter(
            user=self.holder, title='Présentation Vérifiée'
        ).exists())
        self.assertTrue(Notification.objects.filter(
            user=self.holder, notification_type='revocation'
        ).exists())
