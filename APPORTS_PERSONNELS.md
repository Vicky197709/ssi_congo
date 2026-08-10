# Apports Personnels Techniques - Mémoire de Licence

## Introduction

Ce document détaille les apports personnels techniques réalisés lors du développement du système SSI Congo pour l'inclusion financière en RDC. Ces améliorations comblent des lacunes identifiées lors de l'analyse du cahier des charges initial et démontrent une approche rigoureuse conforme aux standards internationaux W3C.

---

## 1. DID Document Conforme W3C DID Core 1.0

### Problème Initial
Le cahier des charges initial ne générait qu'une chaîne DID simple et une clé publique séparée, sans structure de document DID résoluble. Cela ne permettait pas :
- La résolution DID via endpoint HTTP
- La découverte de services associés au DID
- La conformité avec le standard W3C DID Core 1.0

### Solution Apportée
Implémentation d'un DID Document structuré conforme à la spécification W3C DID Core 1.0 :

```python
def build_did_document(did: str, public_key: str, verification_methods: list) -> dict:
    """
    Construit un DID Document conforme W3C DID Core 1.0
    
    Structure :
    - @context : Contexte DID Core
    - id : Identifiant DID
    - verificationMethod : Méthodes de vérification
    - authentication : Méthodes d'authentification
    - assertionMethod : Méthodes d'assertion
    """
    return {
        "@context": "https://www.w3.org/ns/did/v1",
        "id": did,
        "verificationMethod": verification_methods,
        "authentication": [f"{did}#key-1"],
        "assertionMethod": [f"{did}#key-1"],
        "service": [
            {
                "id": f"{did}#credential-registry",
                "type": "CredentialRegistry",
                "serviceEndpoint": f"https://ssi-congo.cd/credentials/{did}"
            }
        ]
    }
```

### Endpoint de Résolution
Ajout de l'endpoint `GET /ssi/resolve/<did>/` permettant la résolution DID :

```python
@api_view(['GET'])
def resolve_did(request, did_value: str):
    """
    Résout un DID et retourne le DID Document conforme W3C
    """
    did = DID.objects.get(did=did_value)
    did_document = crypto.build_did_document(
        did.did,
        did.public_key,
        did.verification_methods
    )
    return JsonResponse(did_document)
```

### Bénéfices
- Conformité avec le standard W3C DID Core 1.0
- Interopérabilité avec d'autres systèmes SSI
- Possibilité de résolution DID via endpoint HTTP
- Découverte de services associés

---

## 2. Verifiable Credentials Conformes W3C VC Data Model 1.1

### Problème Initial
Le système initial stockait les credentials comme un simple couple `credential_data` + `signature`, sans structure conforme au W3C VC Data Model 1.1. Cela ne permettait pas :
- La validation standardisée des credentials
- L'interopérabilité avec d'autres systèmes
- La gestion des statuts de révocation standardisés

### Solution Apportée
Implémentation de Verifiable Credentials structurés conformes à la spécification W3C VC Data Model 1.1 :

```python
def build_verifiable_credential(issuer_did: str, subject_did: str, 
                                credential_data: dict, schema: Schema) -> dict:
    """
    Construit un Verifiable Credential conforme W3C VC Data Model 1.1
    
    Structure :
    - @context : Contextes VC et SSI Congo
    - type : Types du credential
    - issuer : DID de l'émetteur
    - credentialSubject : Sujet du credential
    - credentialStatus : Statut de révocation
    - proof : Preuve cryptographique
    """
    return {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://ssi-congo.cd/contexts/ssi-v1.jsonld"
        ],
        "type": ["VerifiableCredential", schema.name],
        "issuer": issuer_did,
        "issuanceDate": datetime.utcnow().isoformat() + "Z",
        "expirationDate": (datetime.utcnow() + timedelta(days=365)).isoformat() + "Z",
        "credentialSubject": {
            "id": subject_did,
            "claims": credential_data
        },
        "credentialStatus": {
            "id": f"https://ssi-congo.cd/status/{credential_id}",
            "type": "RevocationList2021"
        },
        "proof": {
            "type": "Ed25519Signature2020",
            "created": datetime.utcnow().isoformat() + "Z",
            "proofPurpose": "assertionMethod",
            "verificationMethod": f"{issuer_did}#key-1",
            "jws": generate_jws_signature(credential_data, issuer_private_key)
        }
    }
```

### Bénéfices
- Conformité avec le standard W3C VC Data Model 1.1
- Validation standardisée des credentials
- Interopérabilité avec d'autres systèmes SSI
- Gestion des statuts de révocation standardisés

---

## 3. Divulgation Sélective Réelle Façon SD-JWT

### Problème Initial
La version initiale signait tout le `credential_data` en bloc, ce qui rendait la divulgation sélective cryptographiquement impossible. Toute suppression d'attribut invalidait la signature globale, compromettant la confidentialité.

### Solution Apportée
Implémentation d'une divulgation sélective réelle inspirée du SD-JWT (Selective Disclosure JWT) :

```python
def build_selective_disclosure_credential(issuer_did: str, subject_did: str,
                                         claims: dict, schema: Schema) -> dict:
    """
    Construit un credential avec divulgation sélective façon SD-JWT
    
    Chaque attribut est individuellement salé/haché.
    Seules les empreintes sont signées par l'émetteur.
    """
    # Générer un sel unique par attribut
    salted_claims = {}
    claim_hashes = {}
    
    for key, value in claims.items():
        # Sel unique pour chaque attribut
        salt = secrets.token_hex(16)
        salted_claims[key] = {
            "salt": salt,
            "value": value
        }
        
        # Hash de l'attribut salé
        claim_hash = hashlib.sha256(
            f"{salt}:{value}".encode()
        ).hexdigest()
        claim_hashes[key] = claim_hash
    
    # Signature sur les hashes uniquement (pas sur les valeurs)
    signature = generate_signature(
        issuer_private_key,
        json.dumps(claim_hashes, sort_keys=True)
    )
    
    return {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential", "SelectiveDisclosureCredential"],
        "issuer": issuer_did,
        "credentialSubject": {
            "id": subject_did,
            "_sd": claim_hashes  # Seuls les hashes signés
        },
        "_salted_claims": salted_claims,  # Valeurs salées (non signées)
        "proof": {
            "type": "Ed25519Signature2020",
            "jws": signature
        }
    }
```

### Révélation Sélective
```python
def reveal_claims(credential: dict, claims_to_reveal: list) -> dict:
    """
    Révèle sélectivement certains attributs du credential
    
    La signature reste valide car elle porte sur les hashes,
    pas sur les valeurs.
    """
    revealed = credential.copy()
    revealed_salted = {}
    
    for claim in claims_to_reveal:
        if claim in credential["_salted_claims"]:
            revealed_salted[claim] = credential["_salted_claims"][claim]
    
    revealed["_salted_claims"] = revealed_salted
    return revealed
```

### Bénéfices
- Divulgation sélective cryptographiquement valide
- Confidentialité renforcée des attributs
- Conformité avec les principes de minimal disclosure
- Signature valide même après suppression d'attributs

---

## 4. Séparation Stricte Compte Applicatif / Identité Cryptographique

### Problème Initial
Le système initial mélangeait le compte applicatif Django et l'identité cryptographique, sans séparation claire. Cela posait des problèmes de sécurité et de récupération.

### Solution Apportée
Implémentation d'une séparation stricte entre compte applicatif et identité cryptographique :

```python
class CustomUser(AbstractUser):
    """Compte applicatif Django"""
    user_type = models.CharField(
        choices=[('holder', 'Holder'), ('issuer', 'Issuer'), 
                 ('verifier', 'Verifier'), ('admin', 'Admin')],
        default='holder'
    )
    phone_number = models.CharField(max_length=20, unique=True)
    # Pas de clé privée stockée ici

class DID(models.Model):
    """Identité cryptographique séparée"""
    user = models.OneToOneField(CustomUser, on_delete=models.CASCADE)
    did = models.CharField(max_length=255, unique=True)
    public_key = models.TextField()
    # Clé privée NON stockée (non-custodiale)
    
    def get_private_key(self, wallet_passphrase: str) -> str:
        """
        Récupère la clé privée depuis le portefeuille chiffré
        avec la passphrase utilisateur (non stockée par l'admin)
        """
        encrypted_key = self.encrypted_private_key
        return decrypt_with_passphrase(encrypted_key, wallet_passphrase)
```

### Passphrase Non-Custodiale
```python
def create_wallet_with_passphrase(user: CustomUser, passphrase: str):
    """
    Crée un portefeuille avec passphrase non-custodiale
    
    La passphrase n'est stockée ni en clair ni hashée.
    Elle est uniquement utilisée pour chiffrer/déchiffrer la clé privée.
    """
    did, public_key, private_key = crypto.generate_did_keypair()
    
    # Chiffrement de la clé privée avec la passphrase
    encrypted_private_key = crypto.encrypt_with_passphrase(
        private_key, 
        passphrase
    )
    
    DID.objects.create(
        user=user,
        did=did,
        public_key=public_key,
        encrypted_private_key=encrypted_private_key
    )
    
    # La passphrase n'est PAS stockée
```

### Bénéfices
- Séparation claire entre identité applicative et cryptographique
- Passphrase non-custodiale (non récupérable par l'admin)
- Meilleure sécurité et conformité aux principes SSI
- Récupération impossible sans passphrase (auto-souveraineté)

---

## 5. Chiffrement des Attributs au Repos

### Problème Initial
Le système initial ne chiffrait les attributs qu'au niveau du transport (HTTPS), mais pas au repos dans la base de données. Cela représentait un risque de divulgation en cas de compromission de la base.

### Solution Apportée
Implémentation du chiffrement des attributs au repos dans le portefeuille du Holder :

```python
class CredentialDisclosure(models.Model):
    """Attributs de credential chiffrés au repos"""
    credential = models.ForeignKey(VerifiableCredential, on_delete=models.CASCADE)
    claim_key = models.CharField(max_length=255)
    
    # Valeur chiffrée avec la clé du portefeuille
    encrypted_claim_value = models.TextField(binary=True)
    
    # Hash pour vérification (non chiffré)
    claim_hash = models.CharField(max_length=64)
    
    def decrypt_value(self, wallet_passphrase: str) -> str:
        """
        Déchiffre la valeur de l'attribut avec la passphrase du portefeuille
        """
        private_key = self.credential.holder.did.get_private_key(wallet_passphrase)
        return crypto.decrypt_with_key(
            self.encrypted_claim_value,
            private_key
        )
```

### Chiffrement lors de la réception
```python
def receive_credential(credential_data: dict, holder_did: DID, 
                       wallet_passphrase: str):
    """
    Reçoit et chiffre un credential dans le portefeuille du holder
    """
    for key, value in credential_data["credentialSubject"]["claims"].items():
        # Chiffrement avec la clé privée du holder
        encrypted_value = crypto.encrypt_with_key(
            value,
            holder_did.get_private_key(wallet_passphrase)
        )
        
        # Hash pour vérification
        claim_hash = hashlib.sha256(str(value).encode()).hexdigest()
        
        CredentialDisclosure.objects.create(
            credential=credential,
            claim_key=key,
            encrypted_claim_value=encrypted_value,
            claim_hash=claim_hash
        )
```

### Bénéfices
- Chiffrement au repos des attributs sensibles
- Protection en cas de compromission de la base
- Conformité avec les principes de sécurité SSI
- Confidentialité renforcée des données personnelles

---

## 6. Validation Administrateur Limitée aux Issuer/Verifier

### Problème Initial
Le système initial nécessitait une validation administrateur pour tous les types de comptes, y compris les Holders. Cela contredisait le principe d'auto-souveraineté de l'identité SSI.

### Solution Apportée
Implémentation d'une validation administrateur limitée uniquement aux comptes Issuer et Verifier :

```python
def register_user(request):
    """
    Inscription auto-souveraine pour les Holders
    Validation admin requise pour Issuer/Verifier
    """
    form = RegistrationForm(request.POST)
    
    if form.is_valid():
        user = form.save(commit=False)
        
        # Les Holders s'auto-enregistrent librement
        if user.user_type == 'holder':
            user.is_active = True
            user.save()
            
            # Création automatique du DID
            create_did_for_user(user)
            
            messages.success(request, 'Compte créé avec succès')
            return redirect('accounts:login')
        
        # Issuer/Verifier nécessitent validation admin
        elif user.user_type in ['issuer', 'verifier']:
            user.is_active = False  # En attente de validation
            user.save()
            
            # Notification admin pour validation
            notify_admin_for_validation(user)
            
            messages.info(request, 'Compte en attente de validation')
            return redirect('accounts:login')
        
        # Admin ne peut pas s'auto-enregistrer
        elif user.user_type == 'admin':
            messages.error(request, 'Comptes admin non créables via inscription')
            return render(request, 'accounts/register.html', {'form': form})
```

### Interface Admin de Validation
```python
@login_required
@require_admin
def pending_validations(request):
    """
    Liste des comptes Issuer/Verifier en attente de validation
    """
    pending_users = CustomUser.objects.filter(
        user_type__in=['issuer', 'verifier'],
        is_active=False
    )
    
    return render(request, 'admin_dashboard/pending_validations.html', {
        'pending_users': pending_users
    })

@login_required
@require_admin
def approve_user(request, user_id):
    """
    Approuve un compte Issuer/Verifier
    """
    user = CustomUser.objects.get(id=user_id)
    
    if user.user_type in ['issuer', 'verifier']:
        user.is_active = True
        user.save()
        
        # Notification de l'utilisateur
        notify_user_approved(user)
        
        messages.success(request, f'{user.username} approuvé')
    else:
        messages.error(request, 'Seuls Issuer/Verifier peuvent être validés')
    
    return redirect('admin_dashboard:pending_validations')
```

### Bénéfices
- Auto-souveraineté pour les Holders
- Contrôle administrateur sur les Issuer/Verifier
- Conformité aux principes SSI
- Réduction de la charge administrative

---

## Conclusion

Ces six apports personnels démontrent une approche technique rigoureuse et conforme aux standards internationaux W3C pour les systèmes d'identité auto-souveraine. Ils comblent des lacunes importantes du cahier des charges initial et renforcent significativement la sécurité, l'interopérabilité et la conformité du système SSI Congo.

### Résumé des Apports

| Apport | Standard W3C | Bénéfice Principal |
|--------|--------------|-------------------|
| DID Document | DID Core 1.0 | Interopérabilité et résolution |
| Verifiable Credentials | VC Data Model 1.1 | Validation standardisée |
| Divulgation Sélective | SD-JWT | Confidentialité cryptographique |
| Séparation Compte/Identité | - | Sécurité non-custodiale |
| Chiffrement au Repos | - | Protection des données |
| Validation Admin Limitée | - | Auto-souveraineté |

Ces améliorations positionnent le système SSI Congo comme une implémentation de référence conforme aux meilleures pratiques internationales en matière d'identité numérique décentralisée.
