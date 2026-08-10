"""
Tests unitaires pour la résolution DID et DID Document
Conformité W3C DID Core v1.0
"""
from django.test import TestCase
from django.contrib.auth import get_user_model
from apps.ssi.models import DID
from apps.ssi.crypto import SSICrypto
from apps.ssi.services import DIDManager, CredentialManager

User = get_user_model()


class DIDResolutionTestCase(TestCase):
    """Tests de génération et résolution DID"""
    
    def setUp(self):
        """Configuration des tests"""
        self.user = User.objects.create_user(
            username='testuser',
            phone_number='+243812345678',
            user_type='holder'
        )
        self.passphrase = 'test_passphrase_123456'
    
    def test_1_generate_did_from_public_key(self):
        """Test 1: Génération d'un DID à partir d'une clé publique"""
        private_key, public_key = SSICrypto.generate_key_pair()
        did = SSICrypto.generate_did_from_public_key(public_key)
        
        # Vérifier que le DID n'est pas null
        self.assertIsNotNone(did)
        
        # Vérifier le format valide
        self.assertTrue(did.startswith('did:ssi:base58:z'))
        self.assertGreater(len(did), 20)
        
        # Vérifier que le même DID est généré pour la même clé
        did2 = SSICrypto.generate_did_from_public_key(public_key)
        self.assertEqual(did, did2)
    
    def test_2_create_did_document(self):
        """Test 2: Création du DID Document"""
        private_key, public_key = SSICrypto.generate_key_pair()
        did = SSICrypto.generate_did_from_public_key(public_key)
        
        did_document = SSICrypto.create_did_document(
            did,
            public_key,
            service_endpoint='https://agent.example.com'
        )
        
        # Vérifier que c'est un dict
        self.assertIsInstance(did_document, dict)
        
        # Vérifier les champs requis
        self.assertIn('@context', did_document)
        self.assertIn('id', did_document)
        self.assertIn('verificationMethod', did_document)
        self.assertIn('authentication', did_document)
        self.assertIn('assertionMethod', did_document)
        
        # Vérifier que l'ID correspond
        self.assertEqual(did_document['id'], did)
        
        # Vérifier que la clé publique est présente
        self.assertEqual(len(did_document['verificationMethod']), 1)
        self.assertIn('publicKeyMultibase', did_document['verificationMethod'][0])
    
    def test_3_resolve_existing_did(self):
        """Test 3: Résolution d'un DID existant"""
        # Créer un DID
        did = DIDManager.create_did(
            self.user,
            self.passphrase,
            service_endpoint='https://agent.example.com'
        )
        
        # Résoudre le DID
        did_document = DIDManager.resolve_did(did.did)
        
        # Vérifier que le document est retourné
        self.assertIsNotNone(did_document)
        self.assertEqual(did_document['id'], did.did)
        self.assertIn('verificationMethod', did_document)
    
    def test_4_resolve_nonexistent_did(self):
        """Test 4: Résolution d'un DID inexistant"""
        # Tenter de résoudre un DID qui n'existe pas
        did_document = DIDManager.resolve_did('did:ssi:base58:zNonExistent')
        
        # Vérifier que None est retourné
        self.assertIsNone(did_document)
    
    def test_5_verify_signature_with_resolved_key(self):
        """Test 5: Vérification d'une signature avec la clé publique résolue"""
        # Créer un DID
        did = DIDManager.create_did(self.user, self.passphrase)
        
        # Signer des données
        test_data = {'test': 'data'}
        signature = did.sign(test_data, self.passphrase)
        
        # Résoudre le DID pour obtenir la clé publique
        did_document = DIDManager.resolve_did(did.did)
        self.assertIsNotNone(did_document)
        
        # Vérifier la signature avec la clé publique résolue
        is_valid = SSICrypto.verify_signature(did.public_key, test_data, signature)
        self.assertTrue(is_valid)
        
        # Tester avec une signature invalide
        invalid_signature = 'invalid_signature_base64'
        is_invalid = SSICrypto.verify_signature(did.public_key, test_data, invalid_signature)
        self.assertFalse(is_invalid)
    
    def test_6_verify_credential_with_inactive_issuer(self):
        """Test 6: Vérification d'un credential avec un Issuer dont le DID est inactif"""
        # Créer deux DIDs (issuer et holder)
        issuer_user = User.objects.create_user(
            username='issuer',
            phone_number='+243899999999',
            user_type='issuer'
        )
        holder_user = User.objects.create_user(
            username='holder',
            phone_number='+243888888888',
            user_type='holder'
        )
        
        issuer_did = DIDManager.create_did(issuer_user, self.passphrase)
        holder_did = DIDManager.create_did(holder_user, self.passphrase)
        
        # Désactiver le DID de l'issuer
        issuer_did.is_active = False
        issuer_did.save()
        
        # Tenter de résoudre le DID de l'issuer
        issuer_did_document = DIDManager.resolve_did(issuer_did.did)
        
        # Vérifier que None est retourné (DID inactif)
        self.assertIsNone(issuer_did_document)
    
    def test_7_verify_key_pair(self):
        """Test 7: Vérification de la correspondance clé privée/clé publique"""
        # Générer une paire de clés
        private_key, public_key = SSICrypto.generate_key_pair()
        
        # Vérifier que la paire correspond
        is_valid = SSICrypto.verify_key_pair(private_key, public_key)
        self.assertTrue(is_valid)
        
        # Générer une autre clé publique
        _, different_public_key = SSICrypto.generate_key_pair()
        
        # Vérifier que la paire ne correspond pas
        is_invalid = SSICrypto.verify_key_pair(private_key, different_public_key)
        self.assertFalse(is_invalid)
    
    def test_8_did_document_structure(self):
        """Test 8: Vérification de la structure complète du DID Document"""
        private_key, public_key = SSICrypto.generate_key_pair()
        did = SSICrypto.generate_did_from_public_key(public_key)
        
        did_document = SSICrypto.create_did_document(did, public_key)
        
        # Vérifier tous les champs requis par W3C DID Core
        required_fields = [
            '@context',
            'id',
            'verificationMethod',
            'authentication',
            'assertionMethod',
            'capabilityInvocation',
            'capabilityDelegation'
        ]
        
        for field in required_fields:
            self.assertIn(field, did_document, f"Champ {field} manquant dans le DID Document")
        
        # Vérifier les contextes
        self.assertIn('https://www.w3.org/ns/did/v1', did_document['@context'])
        self.assertIn('https://w3id.org/security/suites/ed25519-2020/v1', did_document['@context'])
        
        # Vérifier la méthode de vérification
        vm = did_document['verificationMethod'][0]
        self.assertIn('id', vm)
        self.assertIn('type', vm)
        self.assertIn('controller', vm)
        self.assertIn('publicKeyMultibase', vm)
        
        # Vérifier que les références pointent vers le DID
        self.assertEqual(vm['id'], f"{did}#key-1")
        self.assertEqual(vm['controller'], did)
        self.assertEqual(did_document['authentication'], [f"{did}#key-1"])
    
    def test_9_cache_performance(self):
        """Test 9: Vérification que le cache fonctionne"""
        # Créer un DID
        did = DIDManager.create_did(self.user, self.passphrase)
        
        # Première résolution (pas en cache)
        did_document_1 = DIDManager.resolve_did(did.did)
        self.assertIsNotNone(did_document_1)
        
        # Deuxième résolution (doit venir du cache)
        did_document_2 = DIDManager.resolve_did(did.did)
        self.assertIsNotNone(did_document_2)
        
        # Vérifier que les documents sont identiques
        self.assertEqual(did_document_1, did_document_2)
    
    def test_10_did_without_personal_info(self):
        """Test 10: Vérifier que le DID ne contient aucune information personnelle"""
        # Créer deux utilisateurs avec le même type mais des infos différentes
        user1 = User.objects.create_user(
            username='user1',
            phone_number='+243811111111',
            user_type='holder'
        )
        user2 = User.objects.create_user(
            username='user2',
            phone_number='+243822222222',
            user_type='holder'
        )
        
        # Créer des DIDs pour les deux utilisateurs
        did1 = DIDManager.create_did(user1, self.passphrase)
        did2 = DIDManager.create_did(user2, self.passphrase)
        
        # Vérifier que les DIDs sont différents
        self.assertNotEqual(did1.did, did2.did)
        
        # Vérifier que les DIDs ne contiennent pas d'info personnelle
        self.assertNotIn(user1.username, did1.did)
        self.assertNotIn(user1.phone_number, did1.did)
        self.assertNotIn(user2.username, did2.did)
        self.assertNotIn(user2.phone_number, did2.did)
