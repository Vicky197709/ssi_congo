"""
Tests for cryptography module
"""
from django.test import TestCase
from apps.ssi.crypto import SSICrypto


class CryptoTest(TestCase):
    """Tests pour les fonctions cryptographiques"""
    
    def test_key_generation(self):
        """Test la génération de clés RSA-2048"""
        private, public = SSICrypto.generate_key_pair()
        self.assertIsNotNone(private)
        self.assertIsNotNone(public)
        self.assertIn('-----BEGIN PRIVATE KEY-----', private)
        self.assertIn('-----BEGIN PUBLIC KEY-----', public)
    
    def test_did_generation(self):
        """Test la génération de DID à partir de la clé publique"""
        private, public = SSICrypto.generate_key_pair()
        did = SSICrypto.generate_did_from_public_key(public)
        self.assertTrue(did.startswith('did:ssi:base58:z'))
        self.assertGreater(len(did), 20)
    
    def test_signature_verification(self):
        """Test la signature et vérification RSA"""
        private, public = SSICrypto.generate_key_pair()
        data = {"test": "value", "number": 123}
        signature = SSICrypto.sign_data(private, data)
        self.assertTrue(SSICrypto.verify_signature(public, data, signature))
        
        # Test avec données modifiées
        modified_data = {"test": "modified", "number": 123}
        self.assertFalse(SSICrypto.verify_signature(public, modified_data, signature))
    
    def test_encryption_decryption(self):
        """Test le chiffrement/déchiffrement AES-256-GCM"""
        private, _ = SSICrypto.generate_key_pair()
        passphrase = "testpassphrase123"
        encrypted = SSICrypto.encrypt_private_key(private, passphrase)
        self.assertNotEqual(encrypted, private)
        
        decrypted = SSICrypto.decrypt_private_key(encrypted, passphrase)
        self.assertEqual(private, decrypted)
        
        # Test avec mauvaise passphrase
        with self.assertRaises(Exception):
            SSICrypto.decrypt_private_key(encrypted, "wrongpassphrase")
    
    def test_sd_jwt_creation(self):
        """Test la création de claims sélectifs avec sels"""
        attributes = {"name": "John Doe", "age": "30", "city": "Kinshasa"}
        claims, salts = SSICrypto.create_selective_claims(attributes)
        
        self.assertIn("name", claims)
        self.assertIn("age", claims)
        self.assertIn("city", claims)
        
        self.assertIn("hash", claims["name"])
        self.assertIn("salt", claims["name"])
        
        self.assertIn("name", salts)
        self.assertIn("age", salts)
        self.assertIn("city", salts)
    
    def test_revealed_claim_verification(self):
        """Test la vérification de claims révélés"""
        attributes = {"name": "John Doe", "age": "30"}
        claims, salts = SSICrypto.create_selective_claims(attributes)
        
        # Vérification correcte
        self.assertTrue(SSICrypto.verify_revealed_claim(
            "John Doe", salts["name"], claims["name"]["hash"]
        ))
        
        # Vérification incorrecte
        self.assertFalse(SSICrypto.verify_revealed_claim(
            "Wrong Name", salts["name"], claims["name"]["hash"]
        ))
    
    def test_hash_functions(self):
        """Test les fonctions de hashage"""
        value = "test_value"
        hash1 = SSICrypto.hash_value(value)
        hash2 = SSICrypto.hash_value(value)
        self.assertEqual(hash1, hash2)
        
        # Test hash avec sel
        salt = "random_salt"
        hash_with_salt = SSICrypto.hash_with_salt(value, salt)
        self.assertNotEqual(hash1, hash_with_salt)
    
    def test_did_document_creation(self):
        """Test la création de DID Document W3C"""
        private, public = SSICrypto.generate_key_pair()
        did = SSICrypto.generate_did_from_public_key(public)
        
        did_document = SSICrypto.create_did_document(did, public)
        
        self.assertIn("@context", did_document)
        self.assertIn("id", did_document)
        self.assertEqual(did_document["id"], did)
        self.assertIn("verificationMethod", did_document)
        self.assertIn("authentication", did_document)
        self.assertIn("assertionMethod", did_document)
    
    def test_jwt_signing_verification(self):
        """Test la signature et vérification JWT"""
        private, public = SSICrypto.generate_key_pair()
        payload = {"sub": "test", "name": "John Doe"}
        
        token = SSICrypto.sign_jwt(private, payload)
        self.assertIsNotNone(token)
        
        decoded = SSICrypto.verify_jwt(public, token)
        self.assertEqual(decoded["sub"], "test")
        self.assertEqual(decoded["name"], "John Doe")
